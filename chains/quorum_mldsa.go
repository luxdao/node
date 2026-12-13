// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// quorum_mldsa.go — the ML-DSA-65 vote lane beside BLS. One verifier takes both:
// a vote's lane is fixed by its signature length, and the schedule decides which
// lanes count at the block's epoch.
package chains

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/bits"
	"sync"
	"time"

	consensuschain "github.com/luxfi/consensus/engine/chain"
	"github.com/luxfi/crypto/bls"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	validators "github.com/luxfi/validators"

	"github.com/luxfi/node/staking/binding"
	"github.com/luxfi/node/upgrade"
)

// voteMLDSAContext is the FIPS 204 context of every consensus vote; distinct
// from the peer-IP, grandfather-binding and precompile contexts.
var voteMLDSAContext = []byte("lux-consensus-vote-mldsa65-v1")

var (
	ErrClassicalSunset  = errors.New("chains: BLS-only vote refused after the classical sunset")
	ErrPQNotActive      = errors.New("chains: ML-DSA vote refused before the post-quantum lane is active")
	ErrVoteSigLen       = errors.New("chains: vote signature is neither a BLS nor an ML-DSA-65 signature")
	ErrNotValidator     = errors.New("chains: voter is not in the validator set at this epoch")
	ErrNoPQKey          = errors.New("chains: voter has no registered ML-DSA key at this epoch")
	ErrBadPQSignature   = errors.New("chains: ML-DSA vote signature failed verification")
	ErrBadBLSSignature  = errors.New("chains: BLS vote signature failed verification")
	ErrLaneClockUnknown = errors.New("chains: P-chain time at the epoch height is unknown")
)

// PQKeyOf is where a validator's ML-DSA-65 public key is read. The P-chain
// registry and the grandfather roster both implement it.
type PQKeyOf interface {
	PQKeyOf(nodeID ids.NodeID, height uint64) (pub []byte, ok bool)
}

// rosterPQKeys answers from the grandfather roster, which names genesis stakers.
type rosterPQKeys struct{ r *binding.Roster }

func (k rosterPQKeys) PQKeyOf(id ids.NodeID, _ uint64) ([]byte, bool) { return k.r.Key(id) }

// pqKeyChain asks each source in order and returns the first key.
type pqKeyChain []PQKeyOf

func (c pqKeyChain) PQKeyOf(id ids.NodeID, h uint64) ([]byte, bool) {
	for _, s := range c {
		if s == nil {
			continue
		}
		if pub, ok := s.PQKeyOf(id, h); ok && len(pub) == mldsa.MLDSA65PublicKeySize {
			return pub, true
		}
	}
	return nil, false
}

// EpochClock is the P-chain time at a P-chain height.
type EpochClock interface {
	TimeAt(ctx context.Context, height uint64) (time.Time, bool)
}

type lanePhase int

const (
	phaseClassical lanePhase = iota
	phaseDual
	phasePQ
)

// laneRules is the one place that decides, for an epoch height, which lanes count
// and who can sign. The verifier and the stake source both read it, so the
// signer set and the vote check cannot disagree.
type laneRules struct {
	state     validators.State
	networkID ids.ID
	sched     upgrade.Schedule
	clock     EpochClock
	keys      PQKeyOf

	mu    sync.Mutex
	cache map[uint64]*laneView
}

// laneView is the answer for one epoch height.
type laneView struct {
	phase   lanePhase
	set     map[ids.NodeID]*validators.GetValidatorOutput
	signers map[ids.NodeID]*validators.GetValidatorOutput
}

const maxLaneViews = 16

func newLaneRules(state validators.State, networkID ids.ID, sched upgrade.Schedule, clock EpochClock, keys PQKeyOf) *laneRules {
	return &laneRules{state: state, networkID: networkID, sched: sched, clock: clock, keys: keys}
}

func (l *laneRules) hasPQ(id ids.NodeID, height uint64) bool {
	if l.keys == nil {
		return false
	}
	pub, ok := l.keys.PQKeyOf(id, height)
	return ok && len(pub) == mldsa.MLDSA65PublicKeySize
}

// view resolves the lane phase and signer set at height. A sunset takes effect
// only while more than two thirds of the carried stake already holds an ML-DSA
// key: below that it stays dual, so retiring BLS can never empty the signer set
// or hand finality to a small PQ-keyed minority.
func (l *laneRules) view(height uint64) (*laneView, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if v, ok := l.cache[height]; ok {
		return v, nil
	}
	v := &laneView{set: validatorSetAtHeight(l.state, l.networkID, height)}
	if l.sched.PQ.IsZero() {
		v.phase = phaseClassical
	} else {
		if l.clock == nil {
			return nil, ErrLaneClockUnknown
		}
		t, ok := l.clock.TimeAt(context.Background(), height)
		if !ok {
			return nil, ErrLaneClockUnknown
		}
		switch {
		case l.sched.ClassicalSunset(t):
			v.phase = phasePQ
		case l.sched.PQActive(t):
			v.phase = phaseDual
		}
	}
	if v.phase == phasePQ {
		var carried, pq uint64
		for id, out := range v.set {
			if out == nil {
				continue
			}
			carried += out.Light
			if l.hasPQ(id, height) {
				pq += out.Light
			}
		}
		// pq > 2/3 carried, overflow-safe.
		h1, l1 := bits.Mul64(pq, 3)
		h2, l2 := bits.Mul64(carried, 2)
		if h1 < h2 || (h1 == h2 && l1 <= l2) {
			v.phase = phaseDual
		}
	}
	v.signers = make(map[ids.NodeID]*validators.GetValidatorOutput, len(v.set))
	for id, out := range v.set {
		if out == nil {
			continue
		}
		hasBLS, hasPQ := len(out.PublicKey) > 0, l.hasPQ(id, height)
		if (v.phase != phasePQ && hasBLS) || (v.phase != phaseClassical && hasPQ) {
			v.signers[id] = out
		}
	}
	if l.cache == nil || len(l.cache) >= maxLaneViews {
		l.cache = make(map[uint64]*laneView, maxLaneViews)
	}
	l.cache[height] = v
	return v, nil
}

// voteFrame is what ML-DSA signs: network and signer bound ahead of the engine's
// canonical message, which already carries chain, height, round, block and set root.
func voteFrame(networkID ids.ID, nodeID ids.NodeID, message []byte) []byte {
	buf := make([]byte, 0, len(networkID)+ids.NodeIDLen+len(message))
	buf = append(buf, networkID[:]...)
	buf = append(buf, nodeID[:]...)
	return append(buf, message...)
}

// --- dual-lane verifier -------------------------------------------------------

type dualVoteVerifier struct {
	bls   *blsVoteVerifier
	rules *laneRules
}

func newDualVoteVerifier(b *blsVoteVerifier, rules *laneRules) *dualVoteVerifier {
	return &dualVoteVerifier{bls: b, rules: rules}
}

// SignatureLen is the length the engine parks early votes at: the lane this node
// signs in now.
func (d *dualVoteVerifier) SignatureLen() int {
	if d.rules.sched.PQActive(time.Now().Add(-upgrade.SignerLead)) {
		return mldsa.MLDSA65SignatureSize
	}
	return bls.SignatureLen
}

// VerifyVote implements consensuschain.VoteVerifier.
func (d *dualVoteVerifier) VerifyVote(nodeID ids.NodeID, message, sig []byte, epochHeight uint64) bool {
	return d.Verify(nodeID, message, sig, epochHeight) == nil
}

// Verify is VerifyVote with the reason a vote does not count.
func (d *dualVoteVerifier) Verify(nodeID ids.NodeID, message, sig []byte, epochHeight uint64) error {
	view, err := d.rules.view(epochHeight)
	if err != nil {
		return err
	}
	switch len(sig) {
	case bls.SignatureLen:
		if view.phase == phasePQ {
			return ErrClassicalSunset
		}
		if !d.bls.VerifyVote(nodeID, message, sig, epochHeight) {
			return ErrBadBLSSignature
		}
		return nil
	case mldsa.MLDSA65SignatureSize:
		if view.phase == phaseClassical {
			return ErrPQNotActive
		}
		if out, ok := view.set[nodeID]; !ok || out == nil {
			return ErrNotValidator
		}
		raw, ok := d.rules.keys.PQKeyOf(nodeID, epochHeight)
		if !ok || len(raw) != mldsa.MLDSA65PublicKeySize {
			return ErrNoPQKey
		}
		pub, err := mldsa.PublicKeyFromBytes(raw, mldsa.MLDSA65)
		if err != nil || !pub.VerifySignatureCtx(voteFrame(d.rules.networkID, nodeID, message), sig, voteMLDSAContext) {
			return ErrBadPQSignature
		}
		return nil
	default:
		return fmt.Errorf("%w: %d bytes", ErrVoteSigLen, len(sig))
	}
}

var _ consensuschain.VoteVerifier = (*dualVoteVerifier)(nil)

// --- signers -----------------------------------------------------------------

// mldsaVoteSigner signs this node's accept votes with its ML-DSA-65 staking key.
type mldsaVoteSigner struct {
	key       *mldsa.PrivateKey
	nodeID    ids.NodeID
	networkID ids.ID
}

func newMLDSAVoteSigner(key *mldsa.PrivateKey, nodeID ids.NodeID, networkID ids.ID) *mldsaVoteSigner {
	if key == nil {
		return nil
	}
	return &mldsaVoteSigner{key: key, nodeID: nodeID, networkID: networkID}
}

// SignVote implements consensuschain.VoteSigner.
func (s *mldsaVoteSigner) SignVote(message []byte) ([]byte, error) {
	return s.key.SignCtx(rand.Reader, voteFrame(s.networkID, s.nodeID, message), voteMLDSAContext)
}

var _ consensuschain.VoteSigner = (*mldsaVoteSigner)(nil)

// laneVoteSigner signs BLS until the post-quantum lane has been live for
// SignerLead, then ML-DSA when this node holds that key.
type laneVoteSigner struct {
	bls   consensuschain.VoteSigner
	pq    consensuschain.VoteSigner
	sched upgrade.Schedule
	now   func() time.Time
}

func newLaneVoteSigner(b, pq consensuschain.VoteSigner, sched upgrade.Schedule) *laneVoteSigner {
	return &laneVoteSigner{bls: b, pq: pq, sched: sched, now: time.Now}
}

// SignVote implements consensuschain.VoteSigner.
func (s *laneVoteSigner) SignVote(message []byte) ([]byte, error) {
	if s.pq != nil && s.sched.PQActive(s.now().Add(-upgrade.SignerLead)) {
		return s.pq.SignVote(message)
	}
	if s.bls == nil {
		if s.pq == nil {
			return nil, errors.New("chains: no vote signing key")
		}
		return s.pq.SignVote(message)
	}
	return s.bls.SignVote(message)
}

var _ consensuschain.VoteSigner = (*laneVoteSigner)(nil)
