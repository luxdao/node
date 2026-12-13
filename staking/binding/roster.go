// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package binding

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
)

var (
	ErrDuplicateNodeID = errors.New("binding: two ML-DSA keys bound to one NodeID")
	ErrDuplicateKey    = errors.New("binding: one ML-DSA key bound to two NodeIDs")
	ErrNotAStaker      = errors.New("binding: NodeID is not a genesis staker")
	ErrUnpinned        = errors.New("binding: roster has not been checked against this node's genesis")
)

// Chain is what the roster needs from the P-chain it is attached to. Each call
// is made under the P-chain's own lock.
type Chain struct {
	// Time is the P-chain's current timestamp.
	Time func(context.Context) (time.Time, error)
	// Height is the P-chain's current height.
	Height func(context.Context) (uint64, error)
	// Stake is every primary-network validator's weight at a height.
	Stake func(ctx context.Context, height uint64) (map[ids.NodeID]uint64, error)
}

// Roster is the full set of bindings a node trusts. Every node holds every
// binding, so a peer's key resolves with no wire change and no per-peer proof.
// A nil *Roster binds nothing.
//
// A binding ends at its sunset time, on the P-chain's clock so a halted chain
// cannot expire it, and not while more than a tenth of the stake is still bound: the
// sunset must not be able to halt the network it was meant to migrate. Staking
// a NodeID proves nothing about its key, so no other chain state ends a binding.
type Roster struct {
	networkID uint32
	genesis   atomic.Pointer[[32]byte]
	byKey     map[string]*Binding
	byNode    map[ids.NodeID]*Binding
	chain     atomic.Pointer[Chain]
	digest    [32]byte

	snapMu   sync.Mutex
	snaps    map[uint64]*snapshot
	released atomic.Pointer[string] // this node's own key, once it has moved to its own NodeID
}

// NewRoster refuses a roster in which one NodeID has two keys or one key has two
// NodeIDs. It cannot check signatures: those commit to the genesis, which a node
// has only after it loads it. Pin does that, and a roster is unusable before it.
func NewRoster(networkID uint32, bs []Binding) (*Roster, error) {
	r := &Roster{
		networkID: networkID,
		byKey:     make(map[string]*Binding, len(bs)),
		byNode:    make(map[ids.NodeID]*Binding, len(bs)),
	}
	for i := range bs {
		b := &bs[i]
		if b.NetworkID != networkID {
			return nil, fmt.Errorf("binding %s: signed for network %d, this is %d", b.NodeID, b.NetworkID, networkID)
		}
		if len(b.MLDSA) != PublicKeySize {
			return nil, fmt.Errorf("binding %s: %w: %d bytes", b.NodeID, ErrBadKey, len(b.MLDSA))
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

// Pin verifies every binding against the genesis this node runs and arms the
// roster. A binding signed for any other genesis refuses the node.
func (r *Roster) Pin(genesis [32]byte) error {
	if r == nil {
		return nil
	}
	for _, b := range r.byNode {
		if err := b.Verify(r.networkID, genesis); err != nil {
			return fmt.Errorf("binding %s: %w", b.NodeID, err)
		}
	}
	r.genesis.Store(&genesis)
	return nil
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

// Attach gives the roster the P-chain. Until then a binding is live; the
// P-chain is not running to say otherwise, and nothing that finalizes a block
// runs before it.
func (r *Roster) Attach(c Chain) {
	if r != nil {
		r.chain.Store(&c)
	}
}

// Now is the P-chain's time and height once attached.
func (r *Roster) Now(ctx context.Context) (t time.Time, height uint64, attached bool, err error) {
	if r == nil {
		return time.Time{}, 0, false, nil
	}
	c := r.chain.Load()
	if c == nil {
		return time.Time{}, 0, false, nil
	}
	if t, err = c.Time(ctx); err != nil {
		return t, 0, true, fmt.Errorf("binding: P-chain time: %w", err)
	}
	if height, err = c.Height(ctx); err != nil {
		return t, 0, true, fmt.Errorf("binding: P-chain height: %w", err)
	}
	return t, height, true, nil
}

// Sunsets lists every binding's NodeID and sunset time.
func (r *Roster) Sunsets() map[ids.NodeID]time.Time {
	out := make(map[ids.NodeID]time.Time, r.Len())
	if r != nil {
		for id, b := range r.byNode {
			out[id] = time.Unix(b.Sunset, 0).UTC()
		}
	}
	return out
}

// snapshot is what the roster needs of the validator set at one height.
type snapshot struct {
	held      bool
	boundMile int
	// gone is the bound NodeIDs that hold no stake at the height.
	gone set.Set[ids.NodeID]
}

const maxSnapshots = 16

func (r *Roster) snapshot(ctx context.Context, c *Chain, height uint64) (*snapshot, error) {
	r.snapMu.Lock()
	defer r.snapMu.Unlock()
	if s, ok := r.snaps[height]; ok {
		return s, nil
	}
	stake, err := c.Stake(ctx, height)
	if err != nil {
		return nil, fmt.Errorf("binding: validator stake at %d: %w", height, err)
	}
	var total, bound, seats, boundSeats uint64
	for id, w := range stake {
		if w == 0 {
			continue
		}
		total += w
		seats++
		if _, ok := r.byNode[id]; ok {
			bound += w
			boundSeats++
		}
	}
	s := &snapshot{gone: set.Set[ids.NodeID]{}}
	if total > 0 {
		// A bound NodeID with no stake has left: its key now speaks as itself.
		// An empty validator set is no information, not a departure.
		for id := range r.byNode {
			if stake[id] == 0 {
				s.gone.Add(id)
			}
		}
		// The sunset takes every bound seat out of consensus at once, so it may
		// fire only when what remains can still finalize. By stake: the bound
		// share is at most a tenth, leaving a margin over the 80% agreement
		// consensus needs. By count: finality needs alpha = floor(2n/3)+1 distinct
		// voters of the n validators, so the seats left must exceed alpha by one.
		// Either failing holds the sunset. Moving either only chooses when it
		// fires, which migration does by design.
		s.held = bound > total/10 || seats-boundSeats < seats*2/3+2
		hi, lo := bits.Mul64(bound, 1000)
		if hi < total {
			q, _ := bits.Div64(hi, lo, total)
			s.boundMile = int(q)
		}
	}
	if r.snaps == nil || len(r.snaps) >= maxSnapshots {
		r.snaps = make(map[uint64]*snapshot, maxSnapshots)
	}
	r.snaps[height] = s
	return s, nil
}

// Held reports whether the sunset must not take effect at height, with the bound
// stake's share in parts per thousand. The answer is a function of the chain at
// height alone, so every node gives a block the same one.
func (r *Roster) Held(ctx context.Context, height uint64) (held bool, boundPerMille int, err error) {
	if r == nil {
		return false, 0, nil
	}
	c := r.chain.Load()
	if c == nil {
		return true, 1000, nil
	}
	s, err := r.snapshot(ctx, c, height)
	if err != nil {
		return false, 0, err
	}
	return s.held, s.boundMile, nil
}

// Release marks mldsa, this node's own key, as having moved to its own ML-DSA
// NodeID: Bound no longer names it, so the node derives that NodeID, while the
// roster still resolves every other binding for its peers.
func (r *Roster) Release(mldsa []byte) {
	if r != nil {
		s := string(mldsa)
		r.released.Store(&s)
	}
}

// Released reports whether mldsa has been released.
func (r *Roster) Released(mldsa []byte) bool {
	if r == nil {
		return false
	}
	p := r.released.Load()
	return p != nil && *p == string(mldsa)
}

// OwnNodeIDs are the ML-DSA NodeIDs the bound keys speak as once their
// bindings end.
func (r *Roster) OwnNodeIDs() set.Set[ids.NodeID] {
	out := set.Set[ids.NodeID]{}
	if r == nil {
		return out
	}
	for _, b := range r.byNode {
		if own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, b.MLDSA); err == nil {
			out.Add(own)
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

// Genesis is the genesis hash the roster was pinned to; zero before Pin.
func (r *Roster) Genesis() [32]byte {
	if r == nil {
		return [32]byte{}
	}
	if g := r.genesis.Load(); g != nil {
		return *g
	}
	return [32]byte{}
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
	if r.Released(mldsa) {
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
		return r.ResolveAt(ctx, mldsa, time.Time{}, 0)
	}
	now, height, attached, err := r.Now(ctx)
	if err != nil {
		return ids.EmptyNodeID, false, err
	}
	if !attached {
		return r.ResolveAt(ctx, mldsa, time.Time{}, 0)
	}
	return r.ResolveAt(ctx, mldsa, now, height)
}

// ResolveAt is Resolve at a given P-chain time and height; a block resolves its
// proposer at its own timestamp and the height its proposer was elected from, so
// every node answers alike. A key resolves to its own ML-DSA NodeID unless a
// binding names it, and then to the bound NodeID until the sunset, and past it
// for as long as more than a tenth of the stake is still bound. A zero time is "no chain
// yet": the binding stands. An unpinned roster resolves nothing.
func (r *Roster) ResolveAt(ctx context.Context, mldsa []byte, at time.Time, height uint64) (ids.NodeID, bool, error) {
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
	if r.genesis.Load() == nil {
		return ids.EmptyNodeID, false, ErrUnpinned
	}
	c := r.chain.Load()
	if at.IsZero() || c == nil {
		return b.NodeID, true, nil
	}
	s, err := r.snapshot(ctx, c, height)
	if err != nil {
		return ids.EmptyNodeID, false, err
	}
	// The bound NodeID holds no stake: the key is no longer speaking for it, and
	// stake that moved to the key's own NodeID must be able to vote.
	if s.gone.Contains(b.NodeID) {
		return own, false, nil
	}
	if at.Before(time.Unix(b.Sunset, 0)) || s.held {
		return b.NodeID, true, nil
	}
	return own, false, nil
}
