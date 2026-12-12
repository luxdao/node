// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package binding

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
)

var (
	ErrDuplicateNodeID = errors.New("binding: two ML-DSA keys bound to one NodeID")
	ErrDuplicateKey    = errors.New("binding: one ML-DSA key bound to two NodeIDs")
	ErrNotAStaker      = errors.New("binding: NodeID is not a genesis staker")
)

// Chain is what the P-chain tells a roster once it is running.
type Chain struct {
	// Height is the current P-chain height.
	Height func(context.Context) (uint64, error)
	// Validator reports whether id is a primary-network validator at height.
	Validator func(ctx context.Context, height uint64, id ids.NodeID) (bool, error)
}

// Roster is the full set of bindings a node trusts. Every node holds every
// binding, so a peer's key resolves with no wire change and no per-peer proof.
// A nil *Roster binds nothing. A Roster is immutable after Attach.
type Roster struct {
	networkID uint32
	byKey     map[string]*Binding
	byNode    map[ids.NodeID]*Binding
	chain     atomic.Pointer[Chain]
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
	return r, nil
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

// Attach gives the roster the P-chain. Until then a binding is live and no key
// has migrated; the P-chain is not running to say otherwise, and nothing that
// finalizes a block runs before it.
func (r *Roster) Attach(c Chain) {
	if r != nil {
		r.chain.Store(&c)
	}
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
// P-chain this roster is attached to.
func (r *Roster) Resolve(ctx context.Context, mldsa []byte) (ids.NodeID, bool, error) {
	if r == nil {
		return resolveOwn(mldsa)
	}
	c := r.chain.Load()
	if c == nil {
		return r.ResolveAt(ctx, mldsa, 0, nil)
	}
	height, err := c.Height(ctx)
	if err != nil {
		return ids.EmptyNodeID, false, fmt.Errorf("binding: P-chain height: %w", err)
	}
	return r.ResolveAt(ctx, mldsa, height, c.Validator)
}

// ResolveAt is Resolve at a given P-chain height, against a given validator
// lookup; a block resolves its proposer at the block's own P-chain height so
// every node answers alike. A key resolves to its own ML-DSA NodeID unless a
// binding is in force, and then to the bound NodeID. A binding is in force
// while height < Sunset and the key's own NodeID is not yet a validator (the
// holder migrated). A nil validator means no chain is up: nothing has migrated.
func (r *Roster) ResolveAt(ctx context.Context, mldsa []byte, height uint64, validator func(context.Context, uint64, ids.NodeID) (bool, error)) (ids.NodeID, bool, error) {
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, mldsa)
	if err != nil {
		return ids.EmptyNodeID, false, err
	}
	if r == nil {
		return own, false, nil
	}
	b, ok := r.byKey[string(mldsa)]
	if !ok {
		return own, false, nil
	}
	if height != 0 && height >= b.Sunset {
		return own, false, nil
	}
	if validator == nil {
		return b.NodeID, true, nil
	}
	migrated, err := validator(ctx, height, own)
	if err != nil {
		return ids.EmptyNodeID, false, fmt.Errorf("binding: validator lookup: %w", err)
	}
	if migrated {
		return own, false, nil
	}
	return b.NodeID, true, nil
}

func resolveOwn(mldsa []byte) (ids.NodeID, bool, error) {
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, mldsa)
	return own, false, err
}
