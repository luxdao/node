// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package binding

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
)

var (
	ErrDuplicateNodeID = errors.New("binding: two ML-DSA keys bound to one NodeID")
	ErrDuplicateKey    = errors.New("binding: one ML-DSA key bound to two NodeIDs")
	ErrNotAStaker      = errors.New("binding: NodeID is not a genesis staker")
)

// Roster is the full set of bindings a node trusts. Every node holds every
// binding, so a peer's key resolves with no wire change and no per-peer proof.
// A nil *Roster binds nothing.
//
// A binding ends at its sunset height and at nothing else. Staking a NodeID
// proves nothing about its key (anyone may stake under any NodeID), so no chain
// state may end a binding or the stake that ends it would be a weapon. A
// validator that moves to its own ML-DSA NodeID does so with a NEW key and a new
// node; the bound key keeps speaking for the certificate NodeID until sunset.
type Roster struct {
	networkID uint32
	byKey     map[string]*Binding
	byNode    map[ids.NodeID]*Binding
	height    atomic.Pointer[func(context.Context) (uint64, error)]
	digest    [32]byte
}

// NewRoster verifies every binding for networkID and refuses a roster in which
// one NodeID has two keys or one key has two NodeIDs.
func NewRoster(networkID uint32, bs []Binding) (*Roster, error) {
	r := &Roster{
		networkID: networkID,
		byKey:     make(map[string]*Binding, len(bs)),
		byNode:    make(map[ids.NodeID]*Binding, len(bs)),
	}
	for i := range bs {
		b := &bs[i]
		if err := b.Verify(networkID); err != nil {
			return nil, fmt.Errorf("binding %s: %w", b.NodeID, err)
		}
		if _, dup := r.byNode[b.NodeID]; dup {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateNodeID, b.NodeID)
		}
		if _, dup := r.byKey[string(b.MLDSA)]; dup {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateKey, b.NodeID)
		}
		r.byNode[b.NodeID] = b
		r.byKey[string(b.MLDSA)] = b
	}
	r.digest = digest(bs)
	return r, nil
}

// Digest commits to every binding in the roster, in NodeID order. Two nodes
// with the same digest resolve every key alike; operators compare it, and a
// node can refuse to run under any other.
func (r *Roster) Digest() [32]byte {
	if r == nil {
		return [32]byte{}
	}
	return r.digest
}

func digest(bs []Binding) [32]byte {
	sorted := slices.SortedFunc(slices.Values(bs), func(a, b Binding) int { return a.NodeID.Compare(b.NodeID) })
	h := sha256.New()
	h.Write([]byte(domain + "/roster"))
	for i := range sorted {
		b := &sorted[i]
		m := b.message()
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(m))))
		h.Write(m)
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b.Sig))))
		h.Write(b.Sig)
	}
	return [32]byte(h.Sum(nil))
}

// Restrict refuses a roster that binds any NodeID outside stakers. A binding
// is grandfathering for the genesis validators only; it must not mint an
// identity for anyone else, whoever holds a signing key.
func (r *Roster) Restrict(stakers set.Set[ids.NodeID]) error {
	if r == nil {
		return nil
	}
	for id := range r.byNode {
		if !stakers.Contains(id) {
			return fmt.Errorf("%w: %s", ErrNotAStaker, id)
		}
	}
	return nil
}

// Attach gives the roster the P-chain's height. Until then a binding is live;
// the P-chain is not running to say otherwise, and nothing that finalizes a
// block runs before it.
func (r *Roster) Attach(height func(context.Context) (uint64, error)) {
	if r != nil {
		r.height.Store(&height)
	}
}

// Height is the P-chain height once attached.
func (r *Roster) Height(ctx context.Context) (uint64, bool, error) {
	if r == nil {
		return 0, false, nil
	}
	f := r.height.Load()
	if f == nil {
		return 0, false, nil
	}
	h, err := (*f)(ctx)
	return h, true, err
}

// Sunsets lists every binding's NodeID and sunset height.
func (r *Roster) Sunsets() map[ids.NodeID]uint64 {
	out := make(map[ids.NodeID]uint64, r.Len())
	if r != nil {
		for id, b := range r.byNode {
			out[id] = b.Sunset
		}
	}
	return out
}

// Key is the ML-DSA key bound to a NodeID.
func (r *Roster) Key(id ids.NodeID) ([]byte, bool) {
	if r == nil {
		return nil, false
	}
	if b, ok := r.byNode[id]; ok {
		return b.MLDSA, true
	}
	return nil, false
}

// Len is the number of bindings.
func (r *Roster) Len() int {
	if r == nil {
		return 0
	}
	return len(r.byNode)
}

// Bound is the NodeID a key is bound to, regardless of chain state. A node
// derives its own NodeID from this; it has no chain at boot.
func (r *Roster) Bound(mldsa []byte) (ids.NodeID, bool) {
	if r == nil {
		return ids.EmptyNodeID, false
	}
	if b, ok := r.byKey[string(mldsa)]; ok {
		return b.NodeID, true
	}
	return ids.EmptyNodeID, false
}

// Resolve is the NodeID a presented ML-DSA key speaks for right now, by the
// P-chain this roster is attached to. The chain is asked only about a key the
// roster names: any other peer resolves without touching it.
func (r *Roster) Resolve(ctx context.Context, mldsa []byte) (ids.NodeID, bool, error) {
	if r == nil || r.byKey[string(mldsa)] == nil {
		return r.ResolveAt(ctx, mldsa, 0)
	}
	height, _, err := r.Height(ctx)
	if err != nil {
		return ids.EmptyNodeID, false, fmt.Errorf("binding: P-chain height: %w", err)
	}
	return r.ResolveAt(ctx, mldsa, height)
}

// ResolveAt is Resolve at a given P-chain height; a block resolves its proposer
// at the height its proposer was elected from, so every node answers alike. A
// key resolves to its own ML-DSA NodeID unless a binding names it and height is
// below the binding's sunset, and then to the bound NodeID. Height 0 is "no
// chain yet": the binding stands.
func (r *Roster) ResolveAt(_ context.Context, mldsa []byte, height uint64) (ids.NodeID, bool, error) {
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, mldsa)
	if err != nil {
		return ids.EmptyNodeID, false, err
	}
	if r == nil {
		return own, false, nil
	}
	b, ok := r.byKey[string(mldsa)]
	if !ok || (height != 0 && height >= b.Sunset) {
		return own, false, nil
	}
	return b.NodeID, true, nil
}
