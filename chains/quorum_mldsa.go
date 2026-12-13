// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// quorum_mldsa.go — the ML-DSA-65 vote lane beside BLS. A vote's lane is fixed by
// its signature length, and the schedule decides which lanes count at the block's
// epoch. A signer holding both keys sends both, so its lane never depends on a
// clock the verifier does not share.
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
// from the peer-IP, grandfather-binding, P-chain registration and precompile
// contexts.
var voteMLDSAContext = []byte("lux-consensus-vote-mldsa65-v1")

// bothSigLen is a BLS signature followed by an ML-DSA-65 signature.
const bothSigLen = bls.SignatureLen + mldsa.MLDSA65SignatureSize

var (
	ErrClassicalSunset  = errors.New("chains: BLS-only vote refused after the classical sunset")
	ErrPQNotActive      = errors.New("chains: ML-DSA vote refused before the post-quantum lane is active")
	ErrVoteSigLen       = errors.New("chains: vote signature is not a BLS, ML-DSA-65 or BLS+ML-DSA-65 signature")
	ErrNotValidator     = errors.New("chains: voter is not in the validator set at this epoch")
	ErrNoPQKey          = errors.New("chains: voter has no registered ML-DSA key at this epoch")
	ErrBadPQSignature   = errors.New("chains: ML-DSA vote signature failed verification")
	ErrBadBLSSignature  = errors.New("chains: BLS vote signature failed verification")
	ErrLaneClockUnknown = errors.New("chains: P-chain time at the epoch height is unknown")
	ErrEmptyEpochSet    = errors.New("chains: validator set at the epoch height is empty or unreadable")
	ErrLaneNoClock      = errors.New("chains: a post-quantum schedule is set but no P-chain epoch clock is wired")
	ErrLaneBadSchedule  = errors.New("chains: post-quantum schedule is invalid")
)

// PQKeyOf is where a validator's ML-DSA-65 public key is read. A source returns
// only keys whose proofs of possession were checked at registration, as the
// P-chain registry does.
type PQKeyOf interface {
	PQKeyOf(nodeID ids.NodeID, height uint64) (pub []byte, ok bool)
}

// EpochClock is the P-chain time at a P-chain height.
type EpochClock interface {
	TimeAt(ctx context.Context, height uint64) (time.Time, bool)
}

// rosterPQKeys answers from the grandfather roster the way ResolveAt does: a
// roster key speaks for its NodeID until the binding's sunset, and past it only
// while the binding is held.
type rosterPQKeys struct {
	r     *binding.Roster
	clock EpochClock
}

func (k rosterPQKeys) names(id ids.NodeID) bool { _, ok := k.r.Key(id); return ok }

func (k rosterPQKeys) PQKeyOf(id ids.NodeID, height uint64) ([]byte, bool) {
	key, ok := k.r.Key(id)
	if !ok || k.clock == nil {
		return nil, false
	}
	t, ok := k.clock.TimeAt(context.Background(), height)
	if !ok {
		return nil, false
	}
	speaks, bound, err := k.r.ResolveAt(context.Background(), key, t, height)
	if err != nil || !bound || speaks != id {
		return nil, false
	}
	return key, true
}

// pqKeys asks the roster for every NodeID it names and the registry for the rest;
// a roster-named NodeID never falls through to the registry.
type pqKeys struct {
	roster   rosterPQKeys
	registry PQKeyOf
}

func (c pqKeys) PQKeyOf(id ids.NodeID, h uint64) ([]byte, bool) {
	if c.roster.names(id) {
		return c.roster.PQKeyOf(id, h)
	}
	if c.registry == nil {
		return nil, false
	}
	pub, ok := c.registry.PQKeyOf(id, h)
	return pub, ok && len(pub) == mldsa.MLDSA65PublicKeySize
}

type lanePhase int

const (
	phaseClassical lanePhase = iota
	phaseDual
	phasePQ
)

// laneRules is the one place that decides, for an epoch height, which lanes count
// and who can sign. The verifier and the stake source both read it.
type laneRules struct {
	state      validators.State
	networkID  ids.ID
	networkNum uint32
	sched      upgrade.PQSchedule
	clock      EpochClock
	keys       PQKeyOf

	mu    sync.Mutex
	cache map[uint64]*laneView

	// The sunset is one-way: the first height at or after the sunset instant whose
	// ML-DSA keys cover more than two thirds of stake latches it for every later
	// height. Both are caches of a function of chain state alone.
	first     *uint64 // first height whose P-chain time reached the sunset
	latch     *uint64 // first height at or after first with the keys in place
	scannedTo uint64  // heights in [first, scannedTo) are known unlatched
}

// laneView is the answer for one epoch height.
type laneView struct {
	phase   lanePhase
	set     map[ids.NodeID]*validators.GetValidatorOutput
	signers map[ids.NodeID]*validators.GetValidatorOutput
}

const maxLaneViews = 16

func newLaneRules(state validators.State, networkID ids.ID, networkNum uint32, sched upgrade.PQSchedule, clock EpochClock, keys PQKeyOf) *laneRules {
	return &laneRules{state: state, networkID: networkID, networkNum: networkNum, sched: sched, clock: clock, keys: keys}
}

func (l *laneRules) hasPQ(id ids.NodeID, height uint64) bool {
	if l.keys == nil {
		return false
	}
	pub, ok := l.keys.PQKeyOf(id, height)
	return ok && len(pub) == mldsa.MLDSA65PublicKeySize
}

func (l *laneRules) timeAt(height uint64) (time.Time, error) {
	if l.clock == nil {
		return time.Time{}, ErrLaneClockUnknown
	}
	t, ok := l.clock.TimeAt(context.Background(), height)
	if !ok {
		return time.Time{}, ErrLaneClockUnknown
	}
	return t, nil
}

// covered reports whether ML-DSA keys hold more than two thirds of the carried
// stake at height.
func (l *laneRules) covered(height uint64) (bool, error) {
	set := validatorSetAtHeight(l.state, l.networkID, height)
	if len(set) == 0 {
		return false, ErrEmptyEpochSet
	}
	var carried, pq uint64
	for id, out := range set {
		if out == nil {
			continue
		}
		carried += out.Light
		if l.hasPQ(id, height) {
			pq += out.Light
		}
	}
	h1, l1 := bits.Mul64(pq, 3)
	h2, l2 := bits.Mul64(carried, 2)
	return carried > 0 && (h1 > h2 || (h1 == h2 && l1 > l2)), nil
}

// sunsetReached is true once the sunset instant has passed AND the keys were
// found in place at some height up to and including height. Caller holds l.mu.
func (l *laneRules) sunsetReached(height uint64) (bool, error) {
	if l.latch != nil {
		return height >= *l.latch, nil
	}
	if l.first == nil {
		lo, hi := uint64(0), height
		for lo < hi {
			mid := lo + (hi-lo)/2
			t, err := l.timeAt(mid)
			if err != nil {
				return false, err
			}
			if l.sched.SunsetAt(t) {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		f := lo
		l.first, l.scannedTo = &f, f
	}
	for k := max(*l.first, l.scannedTo); k <= height; k++ {
		ok, err := l.covered(k)
		if err != nil {
			return false, err
		}
		if ok {
			l.latch = &k
			return true, nil
		}
		l.scannedTo = k + 1
	}
	return false, nil
}

// view resolves the lane phase and signer set at height. A failed or empty set
// read is an error and is never cached.
func (l *laneRules) view(height uint64) (*laneView, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if v, ok := l.cache[height]; ok {
		return v, nil
	}
	set := validatorSetAtHeight(l.state, l.networkID, height)
	if len(set) == 0 {
		return nil, ErrEmptyEpochSet
	}
	v := &laneView{set: set}
	if l.sched.Activation.IsZero() {
		v.phase = phaseClassical
	} else {
		t, err := l.timeAt(height)
		if err != nil {
			return nil, err
		}
		switch {
		case l.sched.ActiveAt(t) && l.sched.SunsetAt(t):
			done, err := l.sunsetReached(height)
			if err != nil {
				return nil, err
			}
			v.phase = phaseDual
			if done {
				v.phase = phasePQ
			}
		case l.sched.ActiveAt(t):
			v.phase = phaseDual
		}
	}
	v.signers = make(map[ids.NodeID]*validators.GetValidatorOutput, len(set))
	for id, out := range set {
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

// voteFrame is what ML-DSA signs: both network identifiers and the signer ahead
// of the engine's canonical message, which carries chain, height, round, block
// and set root.
func voteFrame(networkNum uint32, networkID ids.ID, nodeID ids.NodeID, message []byte) []byte {
	buf := make([]byte, 0, 4+len(networkID)+ids.NodeIDLen+len(message))
	buf = append(buf, byte(networkNum>>24), byte(networkNum>>16), byte(networkNum>>8), byte(networkNum))
	buf = append(buf, networkID[:]...)
	buf = append(buf, nodeID[:]...)
	return append(buf, message...)
}

// --- dual-lane verifier -------------------------------------------------------

type dualVoteVerifier struct {
	bls    *blsVoteVerifier
	rules  *laneRules
	ownLen int
}

// newDualVoteVerifier's ownLen is the length of the votes this node signs.
func newDualVoteVerifier(b *blsVoteVerifier, rules *laneRules, ownLen int) *dualVoteVerifier {
	return &dualVoteVerifier{bls: b, rules: rules, ownLen: ownLen}
}

// SignatureLen is the length the engine parks early votes at: what this node signs.
func (d *dualVoteVerifier) SignatureLen() int { return d.ownLen }

// VerifyVote implements consensuschain.VoteVerifier.
func (d *dualVoteVerifier) VerifyVote(nodeID ids.NodeID, message, sig []byte, epochHeight uint64) bool {
	return d.Verify(nodeID, message, sig, epochHeight) == nil
}

func (d *dualVoteVerifier) verifyBLS(view *laneView, nodeID ids.NodeID, message, sig []byte, h uint64) error {
	out, ok := view.set[nodeID]
	if !ok || out == nil {
		return ErrNotValidator
	}
	if !d.bls.verifyWith(out, nodeID, message, sig, h) {
		return ErrBadBLSSignature
	}
	return nil
}

func (d *dualVoteVerifier) verifyPQ(view *laneView, nodeID ids.NodeID, message, sig []byte, h uint64) error {
	if out, ok := view.set[nodeID]; !ok || out == nil {
		return ErrNotValidator
	}
	raw, ok := d.rules.keys.PQKeyOf(nodeID, h)
	if !ok || len(raw) != mldsa.MLDSA65PublicKeySize {
		return ErrNoPQKey
	}
	pub, err := mldsa.PublicKeyFromBytes(raw, mldsa.MLDSA65)
	if err != nil || !pub.VerifySignatureCtx(voteFrame(d.rules.networkNum, d.rules.networkID, nodeID, message), sig, voteMLDSAContext) {
		return ErrBadPQSignature
	}
	return nil
}

// Verify is VerifyVote with the reason a vote does not count.
func (d *dualVoteVerifier) Verify(nodeID ids.NodeID, message, sig []byte, h uint64) error {
	view, err := d.rules.view(h)
	if err != nil {
		return err
	}
	switch len(sig) {
	case bls.SignatureLen:
		if view.phase == phasePQ {
			return ErrClassicalSunset
		}
		return d.verifyBLS(view, nodeID, message, sig, h)
	case mldsa.MLDSA65SignatureSize:
		if view.phase == phaseClassical {
			return ErrPQNotActive
		}
		return d.verifyPQ(view, nodeID, message, sig, h)
	case bothSigLen:
		b, p := sig[:bls.SignatureLen], sig[bls.SignatureLen:]
		switch view.phase {
		case phaseClassical:
			return d.verifyBLS(view, nodeID, message, b, h)
		case phasePQ:
			return d.verifyPQ(view, nodeID, message, p, h)
		}
		be := d.verifyBLS(view, nodeID, message, b, h)
		if be == nil {
			return nil
		}
		if pe := d.verifyPQ(view, nodeID, message, p, h); pe != nil {
			return errors.Join(be, pe)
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
	key        *mldsa.PrivateKey
	nodeID     ids.NodeID
	networkID  ids.ID
	networkNum uint32
}

func newMLDSAVoteSigner(key *mldsa.PrivateKey, nodeID ids.NodeID, networkID ids.ID, networkNum uint32) *mldsaVoteSigner {
	if key == nil {
		return nil
	}
	return &mldsaVoteSigner{key: key, nodeID: nodeID, networkID: networkID, networkNum: networkNum}
}

// SignVote implements consensuschain.VoteSigner.
func (s *mldsaVoteSigner) SignVote(message []byte) ([]byte, error) {
	return s.key.SignCtx(rand.Reader, voteFrame(s.networkNum, s.networkID, s.nodeID, message), voteMLDSAContext)
}

var _ consensuschain.VoteSigner = (*mldsaVoteSigner)(nil)

// bothVoteSigner signs under both keys, so the vote counts whichever lane the
// verifier's epoch is in.
type bothVoteSigner struct{ bls, pq consensuschain.VoteSigner }

func (s bothVoteSigner) SignVote(message []byte) ([]byte, error) {
	b, err := s.bls.SignVote(message)
	if err != nil {
		return nil, err
	}
	p, err := s.pq.SignVote(message)
	if err != nil {
		return nil, err
	}
	return append(b, p...), nil
}

// voteLanes builds the verifier, signer and stake source for a K>1 chain. With no
// activation scheduled it returns the BLS lane alone. A schedule that is set but
// invalid, or has no epoch clock to be read against, refuses the chain.
func (m *manager) voteLanes(sched upgrade.PQSchedule, state validators.State, networkID ids.ID, blsV *blsVoteVerifier, stake *validatorStakeSource) (consensuschain.VoteVerifier, consensuschain.VoteSigner, error) {
	var blsSigner, pqSigner consensuschain.VoteSigner
	if s := newBLSVoteSigner(m.StakingBLSKey); s != nil {
		blsSigner = s
	}
	if err := sched.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrLaneBadSchedule, err)
	}
	if sched.Activation.IsZero() {
		return blsV, blsSigner, nil
	}
	if m.EpochClock == nil {
		return nil, nil, ErrLaneNoClock
	}
	rules := newLaneRules(state, networkID, m.NetworkID, sched, m.EpochClock,
		pqKeys{roster: rosterPQKeys{r: m.Grandfather, clock: m.EpochClock}, registry: m.PQKeys})
	stake.lanes = rules
	if s := newMLDSAVoteSigner(m.StakingMLDSASigner, m.NodeID, networkID, m.NetworkID); s != nil {
		pqSigner = s
	}
	ownLen, signer := bls.SignatureLen, blsSigner
	switch {
	case blsSigner != nil && pqSigner != nil:
		ownLen, signer = bothSigLen, bothVoteSigner{blsSigner, pqSigner}
	case pqSigner != nil:
		ownLen, signer = mldsa.MLDSA65SignatureSize, pqSigner
	}
	return newDualVoteVerifier(blsV, rules, ownLen), signer, nil
}

// pchainClock reads P-chain time at a height from the P-chain VM.
type pchainClock func(context.Context, uint64) (time.Time, error)

func (f pchainClock) TimeAt(ctx context.Context, h uint64) (time.Time, bool) {
	t, err := f(ctx, h)
	return t, err == nil && !t.IsZero()
}

// publishPQLane takes the vote lane's clock and key registry from the P-chain VM
// when it offers them. A P-chain that does not leaves both nil, which a set
// schedule refuses to start on.
func (m *manager) publishPQLane(vm any) {
	if c, ok := vm.(interface {
		LockedTimeAt(context.Context, uint64) (time.Time, error)
	}); ok {
		m.EpochClock = pchainClock(c.LockedTimeAt)
	}
	if k, ok := vm.(PQKeyOf); ok {
		m.PQKeys = k
	}
}
