// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chains

import (
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luxfi/consensus/engine/chain"
	"github.com/luxfi/crypto/bls"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	validators "github.com/luxfi/validators"
	"github.com/luxfi/validators/validatorstest"

	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
	"github.com/luxfi/node/staking/binding/bindingtest"
	"github.com/luxfi/node/upgrade"
	"github.com/luxfi/node/vms/platformvm/pqkey"
)

var (
	t0      = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	tPQ     = t0.Add(24 * time.Hour)
	tSunset = t0.Add(48 * time.Hour)
	sched   = upgrade.PQSchedule{Activation: tPQ, Sunset: tSunset}
)

type funcClock func(h uint64) (time.Time, bool)

func (f funcClock) TimeAt(_ context.Context, h uint64) (time.Time, bool) { return f(h) }

func at(t time.Time) funcClock {
	return func(uint64) (time.Time, bool) { return t, !t.IsZero() }
}

type mapKeys map[ids.NodeID][]byte

func (m mapKeys) PQKeyOf(id ids.NodeID, _ uint64) ([]byte, bool) { b, ok := m[id]; return b, ok }

type val struct {
	bls blsKey
	pq  *mldsa.PrivateKey // nil: no ML-DSA key
}

func (v val) id() ids.NodeID { return v.bls.nodeID }

type rig struct {
	t       *testing.T
	net     ids.ID
	netNum  uint32
	vals    []val
	present func(h uint64) []val
	clock   funcClock
	height  uint64
	rules   *laneRules
	ver     *dualVoteVerifier
	stake   *validatorStakeSource
}

func newVals(t *testing.T, n, withPQ int, _ bool) []val {
	t.Helper()
	var out []val
	for i := 0; i < n; i++ {
		v := val{bls: newBLSKey(t)}
		if i < withPQ {
			k, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
			if err != nil {
				t.Fatal(err)
			}
			v.pq = k
		}
		out = append(out, v)
	}
	return out
}

func newRig(t *testing.T, n, withPQ int, clock funcClock) *rig {
	t.Helper()
	vals := newVals(t, n, withPQ, false)
	return buildRig(t, ids.GenerateTestID(), 1, vals, func(uint64) []val { return vals }, clock)
}

// buildRig makes a node's whole view out of fresh state objects, so two calls
// over the same world are two independent nodes.
func buildRig(t *testing.T, net ids.ID, netNum uint32, vals []val, present func(uint64) []val, clock funcClock) *rig {
	t.Helper()
	r := &rig{t: t, net: net, netNum: netNum, vals: vals, present: present, clock: clock, height: 7}
	keys := mapKeys{}
	for _, v := range vals {
		if v.pq != nil {
			keys[v.id()] = v.pq.PublicKey.Bytes()
		}
	}
	state := validatorstest.NewTestState()
	state.GetValidatorSetF = func(_ context.Context, h uint64, n ids.ID) (map[ids.NodeID]*validators.GetValidatorOutput, error) {
		out := map[ids.NodeID]*validators.GetValidatorOutput{}
		if n != net {
			return out, nil
		}
		for _, v := range present(h) {
			out[v.id()] = &validators.GetValidatorOutput{NodeID: v.id(), PublicKey: v.bls.pkComp, Light: 1, Weight: 1}
		}
		return out, nil
	}
	r.rules = newLaneRules(state, net, netNum, sched, clock, keys)
	r.ver = newDualVoteVerifier(newBLSVoteVerifier(state, net), r.rules, bothSigLen)
	r.stake = newValidatorStakeSource(state, net)
	r.stake.lanes = r.rules
	return r
}

func (r *rig) msg() []byte {
	return chain.CanonicalVoteMessage(chain.VotePosition{ChainID: ids.GenerateTestID(), Height: 5, BlockID: ids.GenerateTestID()})
}

func (r *rig) blsSig(i int, m []byte) []byte { return blsSigBytes(r.t, r.vals[i].bls, m) }

func (r *rig) pqSig(i int, m []byte) []byte {
	sig, err := newMLDSAVoteSigner(r.vals[i].pq, r.vals[i].id(), r.net, r.netNum).SignVote(m)
	if err != nil {
		r.t.Fatal(err)
	}
	return sig
}

func (r *rig) bothSig(i int, m []byte) []byte {
	return append(append([]byte(nil), r.blsSig(i, m)...), r.pqSig(i, m)...)
}

func (r *rig) verify(i int, m, sig []byte) error {
	return r.ver.Verify(r.vals[i].id(), m, sig, r.height)
}

func TestLanes_PhaseAcceptance(t *testing.T) {
	cases := []struct {
		name                  string
		at                    time.Time
		wantBLS, wantPQ, both error
	}{
		{"before PQ", t0, nil, ErrPQNotActive, nil},
		{"dual", tPQ.Add(time.Hour), nil, nil, nil},
		{"after sunset", tSunset.Add(time.Hour), ErrClassicalSunset, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 5, 5, at(c.at))
			m := r.msg()
			if err := r.verify(0, m, r.blsSig(0, m)); !errors.Is(err, c.wantBLS) {
				t.Fatalf("BLS lane: got %v want %v", err, c.wantBLS)
			}
			if err := r.verify(0, m, r.pqSig(0, m)); !errors.Is(err, c.wantPQ) {
				t.Fatalf("PQ lane: got %v want %v", err, c.wantPQ)
			}
			if err := r.verify(0, m, r.bothSig(0, m)); !errors.Is(err, c.both) {
				t.Fatalf("both lanes: got %v want %v", err, c.both)
			}
		})
	}
}

func TestLanes_BothSigLaneRules(t *testing.T) {
	m := func(r *rig) []byte { return r.msg() }
	junk := make([]byte, mldsa.MLDSA65SignatureSize)

	// Dual: either half is enough, neither is not.
	r := newRig(t, 3, 3, at(tPQ.Add(time.Hour)))
	msg := m(r)
	if err := r.verify(0, msg, append(r.blsSig(0, msg), junk...)); err != nil {
		t.Fatalf("good BLS half, bad PQ half: %v", err)
	}
	if err := r.verify(0, msg, append(append([]byte(nil), make([]byte, bls.SignatureLen)...), r.pqSig(0, msg)...)); err != nil {
		t.Fatalf("bad BLS half, good PQ half: %v", err)
	}
	err := r.verify(0, msg, append(make([]byte, bls.SignatureLen), junk...))
	if !errors.Is(err, ErrBadBLSSignature) || !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("both halves bad: %v", err)
	}
	// After sunset the BLS half is ignored and the PQ half decides.
	r = newRig(t, 3, 3, at(tSunset.Add(time.Hour)))
	msg = m(r)
	if err := r.verify(0, msg, append(r.blsSig(0, msg), junk...)); !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("sunset, PQ half bad: %v", err)
	}
	// Before the PQ instant the PQ half is ignored and the BLS half decides.
	r = newRig(t, 3, 3, at(t0))
	msg = m(r)
	if err := r.verify(0, msg, append(make([]byte, bls.SignatureLen), r.pqSig(0, msg)...)); !errors.Is(err, ErrBadBLSSignature) {
		t.Fatalf("classical, BLS half bad: %v", err)
	}
}

func TestLanes_ForgedAndReplayedRejected(t *testing.T) {
	r := newRig(t, 5, 5, at(tPQ.Add(time.Hour)))
	m := r.msg()
	sig := r.pqSig(0, m)

	if err := r.verify(1, m, sig); !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("replay as another signer: %v", err)
	}
	other := chain.CanonicalVoteMessage(chain.VotePosition{ChainID: ids.GenerateTestID(), Height: 6, BlockID: ids.GenerateTestID()})
	if err := r.verify(0, other, sig); !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("replay at another position: %v", err)
	}
	// Same position fields, one field at a time.
	pos := chain.VotePosition{ChainID: ids.GenerateTestID(), Height: 5, Round: 1, BlockID: ids.GenerateTestID()}
	signed := r.pqSig(0, chain.CanonicalVoteMessage(pos))
	for name, mut := range map[string]func(p *chain.VotePosition){
		"chain":  func(p *chain.VotePosition) { p.ChainID = ids.GenerateTestID() },
		"height": func(p *chain.VotePosition) { p.Height++ },
		"round":  func(p *chain.VotePosition) { p.Round++ },
		"block":  func(p *chain.VotePosition) { p.BlockID = ids.GenerateTestID() },
	} {
		p := pos
		mut(&p)
		if err := r.verify(0, chain.CanonicalVoteMessage(p), signed); !errors.Is(err, ErrBadPQSignature) {
			t.Fatalf("replay across %s: %v", name, err)
		}
	}
	// Another network: each of the numeric id and the id alone.
	for name, s := range map[string]*mldsaVoteSigner{
		"network number": newMLDSAVoteSigner(r.vals[0].pq, r.vals[0].id(), r.net, r.netNum+1),
		"network id":     newMLDSAVoteSigner(r.vals[0].pq, r.vals[0].id(), ids.GenerateTestID(), r.netNum),
	} {
		foreign, _ := s.SignVote(m)
		if err := r.verify(0, m, foreign); !errors.Is(err, ErrBadPQSignature) {
			t.Fatalf("replay across %s: %v", name, err)
		}
	}
	bare, _ := r.vals[0].pq.SignCtx(rand.Reader, m, []byte("lux-peer-signed-ip-v1"))
	if err := r.verify(0, m, bare); !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("cross-context signature: %v", err)
	}
	bad := append([]byte(nil), sig...)
	bad[10] ^= 1
	if err := r.verify(0, m, bad); !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("tampered: %v", err)
	}
	if err := r.verify(0, m, sig[:100]); !errors.Is(err, ErrVoteSigLen) {
		t.Fatalf("length: %v", err)
	}
}

func TestLanes_NonValidatorAndKeylessRejected(t *testing.T) {
	r := newRig(t, 5, 4, at(tPQ.Add(time.Hour)))
	m := r.msg()
	k, _ := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	sig, _ := newMLDSAVoteSigner(k, r.vals[4].id(), r.net, r.netNum).SignVote(m)
	if err := r.verify(4, m, sig); !errors.Is(err, ErrNoPQKey) {
		t.Fatalf("keyless: %v", err)
	}
	out := ids.GenerateTestNodeID()
	r.rules.keys = mapKeys{out: k.PublicKey.Bytes()}
	sig, _ = newMLDSAVoteSigner(k, out, r.net, r.netNum).SignVote(m)
	if err := r.ver.Verify(out, m, sig, r.height); !errors.Is(err, ErrNotValidator) {
		t.Fatalf("outsider: %v", err)
	}
}

func TestLanes_MixedLanesCountOncePerSigner(t *testing.T) {
	r := newRig(t, 5, 5, at(tPQ.Add(time.Hour)))
	pos := chain.VotePosition{ChainID: ids.GenerateTestID(), Height: 5, BlockID: ids.GenerateTestID()}
	m := chain.CanonicalVoteMessage(pos)
	var votes []chain.SignedVote
	for i := range r.vals {
		sig := r.blsSig(i, m)
		switch i % 3 {
		case 1:
			sig = r.pqSig(i, m)
		case 2:
			sig = r.bothSig(i, m)
		}
		votes = append(votes, chain.SignedVote{NodeID: r.vals[i].id(), Accept: true, Signature: sig})
	}
	qc, err := chain.AssembleQuorumCert(pos, chain.Quasar, uint32(chain.SignerFloor(chain.Quasar, 5)), votes)
	if err != nil {
		t.Fatal(err)
	}
	if err := qc.VerifyWeighted(r.ver, r.stake, r.height); err != nil {
		t.Fatalf("mixed-lane cert: %v", err)
	}
	cp := *qc
	cp.Votes = append(append([]chain.SignedVote(nil), qc.Votes...), chain.SignedVote{NodeID: qc.Votes[len(qc.Votes)-1].NodeID, Accept: true, Signature: r.blsSig(len(r.vals)-1, m)})
	if err := cp.Verify(r.ver, r.height); !errors.Is(err, chain.ErrQCNotStrictlyIncreasing) {
		t.Fatalf("duplicate signer: %v", err)
	}
	if n, s := r.stake.SignerCount(r.height), r.stake.SignerStake(r.height); n != 5 || s != 5 {
		t.Fatalf("dual accounting double counts: n=%d stake=%d", n, s)
	}
}

func TestLanes_SignerAccounting(t *testing.T) {
	var now atomic.Pointer[time.Time]
	set := func(tm time.Time) { now.Store(&tm) }
	set(t0)
	r := newRig(t, 6, 4, func(uint64) (time.Time, bool) { return *now.Load(), true })
	if n := r.stake.SignerCount(r.height); n != 6 {
		t.Fatalf("classical: %d", n)
	}
	set(tPQ.Add(time.Hour))
	r.rules.cache = nil
	if n := r.stake.SignerCount(r.height); n != 6 {
		t.Fatalf("dual: %d (a validator with either key counts once)", n)
	}
	// 4 of 6 is exactly two thirds: the sunset does not fire.
	set(tSunset.Add(time.Hour))
	r.rules.cache = nil
	if n, s := r.stake.SignerCount(r.height), r.stake.SignerStake(r.height); n != 6 || s != 6 {
		t.Fatalf("sunset held: n=%d stake=%d", n, s)
	}
	r5 := newRig(t, 6, 5, at(tSunset.Add(time.Hour)))
	if n := r5.stake.SignerCount(r5.height); n != 5 {
		t.Fatalf("sunset: %d", n)
	}
	r0 := newRig(t, 6, 0, at(tSunset.Add(time.Hour)))
	if n := r0.stake.SignerCount(r0.height); n != 6 {
		t.Fatalf("no PQ keys, sunset must hold: %d", n)
	}
	m := r0.msg()
	if err := r0.verify(0, m, r0.blsSig(0, m)); err != nil {
		t.Fatalf("held sunset must keep BLS counting: %v", err)
	}
}

// The sunset is one-way: once the keys have been in place at an epoch, a later
// epoch that dilutes them with keyless stake does not bring BLS back.
func TestLanes_SunsetIsOneWay(t *testing.T) {
	net := ids.GenerateTestID()
	vals := newVals(t, 12, 7, false) // 0..6 keyed, 7..11 keyless
	// Heights below 10 precede the sunset; from 10 on the sunset instant has passed.
	clock := func(h uint64) (time.Time, bool) {
		if h < 10 {
			return tPQ.Add(time.Hour), true
		}
		return tSunset.Add(time.Duration(h-10) * time.Minute), true
	}
	// 10: 6 keyed of 9 (exactly 2/3, held). 12: 7 of 9 (latches). 13: 7 of 12.
	present := func(h uint64) []val {
		switch {
		case h <= 11:
			return append(append([]val(nil), vals[:6]...), vals[7:10]...)
		case h == 12:
			return append(append([]val(nil), vals[:7]...), vals[7:9]...)
		default:
			return vals
		}
	}
	for _, order := range [][]uint64{{10, 11, 12, 13, 14}, {14, 13, 12, 11, 10}, {13}} {
		r := buildRig(t, net, 1, vals, present, clock)
		for _, h := range order {
			r.height = h
			m := r.msg()
			n := r.stake.SignerCount(h)
			switch {
			case h < 12:
				if n != 9 {
					t.Fatalf("order %v height %d: held sunset must keep all 9 signers, got %d", order, h, n)
				}
				if err := r.verify(0, m, r.blsSig(0, m)); err != nil {
					t.Fatalf("order %v height %d: %v", order, h, err)
				}
			default:
				if n != 7 {
					t.Fatalf("order %v height %d: want 7 keyed signers, got %d", order, h, n)
				}
				if err := r.verify(0, m, r.blsSig(0, m)); !errors.Is(err, ErrClassicalSunset) {
					t.Fatalf("order %v height %d: BLS after the latch: %v", order, h, err)
				}
				// Keyless stake is excluded, not tolerated.
				if h == 13 {
					if err := r.verify(10, m, r.blsSig(10, m)); !errors.Is(err, ErrClassicalSunset) {
						t.Fatalf("keyless validator's BLS vote after the latch: %v", err)
					}
				}
			}
		}
	}
}

func TestLanes_EpochLagIgnoresWallClock(t *testing.T) {
	// Wall clock is 2030+; the epoch's P-chain time is hours old.
	for _, c := range []struct {
		name string
		at   time.Time
	}{{"before PQ", t0}, {"dual", tPQ.Add(time.Minute)}, {"after sunset", tSunset.Add(time.Minute)}} {
		r := newRig(t, 5, 5, at(c.at))
		m := r.msg()
		if err := r.verify(2, m, r.bothSig(2, m)); err != nil {
			t.Fatalf("%s: a node holding both keys must count at any epoch: %v", c.name, err)
		}
	}
	// A node that signs ML-DSA alone loses its vote while the epoch precedes the lane.
	r := newRig(t, 5, 5, at(t0))
	m := r.msg()
	if err := r.verify(2, m, r.pqSig(2, m)); !errors.Is(err, ErrPQNotActive) {
		t.Fatalf("PQ-only at a lagging epoch: %v", err)
	}
}

func TestLanes_EmptySetIsErrorNotCached(t *testing.T) {
	var ready atomic.Bool
	vals := newVals(t, 4, 4, false)
	r := buildRig(t, ids.GenerateTestID(), 1, vals, func(uint64) []val {
		if !ready.Load() {
			return nil
		}
		return vals
	}, at(tPQ.Add(time.Hour)))
	m := r.msg()
	if err := r.verify(0, m, r.blsSig(0, m)); !errors.Is(err, ErrEmptyEpochSet) {
		t.Fatalf("empty set: %v", err)
	}
	if n := r.stake.SignerCount(r.height); n != 0 {
		t.Fatalf("empty set must not count signers: %d", n)
	}
	ready.Store(true)
	if err := r.verify(0, m, r.blsSig(0, m)); err != nil {
		t.Fatalf("a transient empty read poisoned the cache: %v", err)
	}
	if n := r.stake.SignerCount(r.height); n != 4 {
		t.Fatalf("signers after recovery: %d", n)
	}
}

func TestLanes_ClockUnknownFailsClosed(t *testing.T) {
	r := newRig(t, 3, 3, at(time.Time{}))
	m := r.msg()
	if err := r.verify(0, m, r.blsSig(0, m)); !errors.Is(err, ErrLaneClockUnknown) {
		t.Fatalf("got %v", err)
	}
	if r.stake.SignerCount(r.height) != 0 {
		t.Fatal("unknown clock must fail closed")
	}
}

func TestLanes_InertScheduleIsBLSOnly(t *testing.T) {
	r := newRig(t, 3, 3, at(time.Time{}))
	r.rules.sched = upgrade.PQSchedule{}
	m := r.msg()
	if err := r.verify(0, m, r.blsSig(0, m)); err != nil {
		t.Fatal(err)
	}
	if err := r.verify(0, m, r.pqSig(0, m)); !errors.Is(err, ErrPQNotActive) {
		t.Fatal(err)
	}
}

func TestLanes_DeterministicAcrossNodes(t *testing.T) {
	net := ids.GenerateTestID()
	vals := newVals(t, 5, 3, false)
	all := func(uint64) []val { return vals }
	a := buildRig(t, net, 1, vals, all, at(tSunset.Add(time.Hour)))
	b := buildRig(t, net, 1, vals, all, at(tSunset.Add(time.Hour)))
	if a.rules == b.rules || a.rules.state == b.rules.state || a.ver == b.ver {
		t.Fatal("the two nodes share state")
	}
	m := a.msg()
	for i := range vals {
		sigs := [][]byte{a.blsSig(i, m)}
		if vals[i].pq != nil {
			sigs = append(sigs, a.pqSig(i, m), a.bothSig(i, m))
		}
		for _, sig := range sigs {
			ea, eb := a.verify(i, m, sig), b.verify(i, m, sig)
			if (ea == nil) != (eb == nil) || (ea != nil && ea.Error() != eb.Error()) {
				t.Fatalf("validator %d diverges: %v vs %v", i, ea, eb)
			}
		}
	}
	if a.stake.SignerCount(7) != b.stake.SignerCount(7) || a.stake.SignerStake(7) != b.stake.SignerStake(7) {
		t.Fatal("signer accounting diverges")
	}
}

func TestLanes_ConcurrentVerify(t *testing.T) {
	r := newRig(t, 5, 5, at(tSunset.Add(time.Hour)))
	m := r.msg()
	sigs := make([][]byte, 5)
	for i := range sigs {
		sigs[i] = r.bothSig(i, m)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range sigs {
				if err := r.verify(i, m, sigs[i]); err != nil {
					t.Error(err)
				}
				_ = r.stake.SignerCount(r.height)
			}
		}()
	}
	wg.Wait()
}

// --- manager wiring ------------------------------------------------------------

func newTestManager(t *testing.T, clock EpochClock, withBLS, withPQ bool) *manager {
	t.Helper()
	m := &manager{}
	m.NetworkID = 1337
	m.NodeID = ids.GenerateTestNodeID()
	m.EpochClock = clock
	m.PQKeys = mapKeys{}
	if withBLS {
		sk, err := bls.NewSecretKey()
		if err != nil {
			t.Fatal(err)
		}
		m.StakingBLSKey = sk
	}
	if withPQ {
		k, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
		if err != nil {
			t.Fatal(err)
		}
		m.StakingMLDSASigner = k
	}
	return m
}

func TestVoteLanes_ScheduleWithoutClockRefusesToStart(t *testing.T) {
	m := newTestManager(t, nil, true, true)
	state := validatorstest.NewTestState()
	net := ids.GenerateTestID()
	_, _, err := m.voteLanes(sched, state, net, newBLSVoteVerifier(state, net), newValidatorStakeSource(state, net))
	if !errors.Is(err, ErrLaneNoClock) {
		t.Fatalf("got %v", err)
	}
}

func TestVoteLanes_InvalidScheduleRefusesToStart(t *testing.T) {
	m := newTestManager(t, at(t0), true, true)
	state := validatorstest.NewTestState()
	net := ids.GenerateTestID()
	bad := upgrade.PQSchedule{Sunset: tSunset}
	_, _, err := m.voteLanes(bad, state, net, newBLSVoteVerifier(state, net), newValidatorStakeSource(state, net))
	if !errors.Is(err, ErrLaneBadSchedule) {
		t.Fatalf("got %v", err)
	}
}

func TestVoteLanes_UnsetScheduleKeepsBLSOnly(t *testing.T) {
	m := newTestManager(t, nil, true, true)
	state := validatorstest.NewTestState()
	net := ids.GenerateTestID()
	b := newBLSVoteVerifier(state, net)
	stake := newValidatorStakeSource(state, net)
	v, s, err := m.voteLanes(upgrade.PQSchedule{}, state, net, b, stake)
	if err != nil {
		t.Fatal(err)
	}
	if v != chain.VoteVerifier(b) || stake.lanes != nil {
		t.Fatal("an unset schedule must leave the BLS lane untouched")
	}
	sig, err := s.SignVote([]byte("m"))
	if err != nil || len(sig) != bls.SignatureLen {
		t.Fatalf("len %d err %v", len(sig), err)
	}
}

func TestVoteLanes_SignerLaneAndSignatureLen(t *testing.T) {
	for _, c := range []struct {
		name         string
		bls, pq      bool
		wantSigLen   int
		wantVerifier int
	}{
		{"both keys", true, true, bothSigLen, bothSigLen},
		{"BLS only", true, false, bls.SignatureLen, bls.SignatureLen},
		{"ML-DSA only", false, true, mldsa.MLDSA65SignatureSize, mldsa.MLDSA65SignatureSize},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := newTestManager(t, at(tPQ.Add(time.Hour)), c.bls, c.pq)
			state := validatorstest.NewTestState()
			net := ids.GenerateTestID()
			stake := newValidatorStakeSource(state, net)
			v, s, err := m.voteLanes(sched, state, net, newBLSVoteVerifier(state, net), stake)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := s.SignVote([]byte("m"))
			if err != nil || len(sig) != c.wantSigLen {
				t.Fatalf("signed %d B, want %d (err %v)", len(sig), c.wantSigLen, err)
			}
			if got := v.(interface{ SignatureLen() int }).SignatureLen(); got != c.wantVerifier || got != len(sig) {
				t.Fatalf("SignatureLen %d, want %d and equal to what is signed (%d)", got, c.wantVerifier, len(sig))
			}
			if stake.lanes == nil {
				t.Fatal("the stake source must read the lane rules")
			}
		})
	}
}

// A vote this node signs verifies on a peer's verifier under every phase.
func TestVoteLanes_RoundTripThroughManager(t *testing.T) {
	r := newRig(t, 4, 4, at(tPQ.Add(time.Hour)))
	m := newTestManager(t, r.clock, false, false)
	m.NodeID = r.vals[0].id()
	m.NetworkID = r.netNum
	m.StakingBLSKey = r.vals[0].bls.sk
	m.StakingMLDSASigner = r.vals[0].pq
	v, s, err := m.voteLanes(sched, r.rules.state, r.net, r.ver.bls, r.stake)
	if err != nil {
		t.Fatal(err)
	}
	msg := r.msg()
	sig, _ := s.SignVote(msg)
	for _, at := range []time.Time{t0, tPQ.Add(time.Hour), tSunset.Add(time.Hour)} {
		r.rules.clock = funcClock(func(uint64) (time.Time, bool) { return at, true })
		r.rules.cache = nil
		if !v.VerifyVote(r.vals[0].id(), msg, sig, r.height) {
			t.Fatalf("own vote refused at %v", at)
		}
	}
}

// --- key source ----------------------------------------------------------------

// A roster-named NodeID whose binding has ended and is not held yields no key
// through the lane, and its ML-DSA vote is refused for want of one.
func TestLanes_EndedBindingYieldsNoKey(t *testing.T) {
	cert, err := staking.NewTLSCert()
	if err != nil {
		t.Fatal(err)
	}
	id := ids.NodeIDFromCert(&ids.Certificate{Raw: cert.Leaf.Raw, PublicKey: cert.Leaf.PublicKey})
	granted, _ := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	const sunset = int64(2_000_000_000)
	b, err := binding.Sign(1, bindingtest.Genesis, cert.PrivateKey.(crypto.Signer), cert.Leaf.Raw, granted.PublicKey.Bytes(), sunset)
	if err != nil {
		t.Fatal(err)
	}
	roster, err := binding.NewRoster(1, []binding.Binding{*b})
	if err != nil {
		t.Fatal(err)
	}
	if err := roster.Pin(bindingtest.Genesis); err != nil {
		t.Fatal(err)
	}
	var now atomic.Int64
	now.Store(sunset - 10)
	roster.Attach(bindingtest.Chain(roster, func() time.Time { return bindingtest.Unix(now.Load()) }, func() bool { return false }))
	keys := pqkey.Merge(nil, roster, func(uint64) (time.Time, error) { return bindingtest.Unix(now.Load()), nil })

	// A validator set holding that NodeID, voted under the lane.
	bk := newBLSKey(t)
	bk.nodeID = id
	state := validatorstest.NewTestState()
	net := ids.GenerateTestID()
	state.GetValidatorSetF = func(context.Context, uint64, ids.ID) (map[ids.NodeID]*validators.GetValidatorOutput, error) {
		return map[ids.NodeID]*validators.GetValidatorOutput{id: {NodeID: id, PublicKey: bk.pkComp, Light: 1, Weight: 1}}, nil
	}
	rules := newLaneRules(state, net, 1, upgrade.PQSchedule{Activation: bindingtest.Unix(1)}, funcClock(func(uint64) (time.Time, bool) { return bindingtest.Unix(now.Load()), true }), keys)
	ver := newDualVoteVerifier(newBLSVoteVerifier(state, net), rules, bothSigLen)
	msg := chain.CanonicalVoteMessage(chain.VotePosition{ChainID: ids.GenerateTestID(), Height: 5, BlockID: ids.GenerateTestID()})
	sig, _ := newMLDSAVoteSigner(granted, id, net, 1).SignVote(msg)

	if err := ver.Verify(id, msg, sig, 7); err != nil {
		t.Fatalf("binding standing: %v", err)
	}
	now.Store(sunset + 10)
	rules.cache = nil
	if err := ver.Verify(id, msg, sig, 7); !errors.Is(err, ErrNoPQKey) {
		t.Fatalf("binding ended: %v", err)
	}
}

func blsSigBytes(t *testing.T, k blsKey, m []byte) []byte {
	t.Helper()
	sig, err := k.sk.Sign(m)
	if err != nil {
		t.Fatal(err)
	}
	return bls.SignatureToBytes(sig)
}

// TestLanes_Sizes measures what the lane adds to a vote and to a cert.
func TestLanes_Sizes(t *testing.T) {
	for _, n := range []int{5, 21} {
		r := newRig(t, n, n, at(tPQ.Add(time.Hour)))
		pos := chain.VotePosition{ChainID: ids.GenerateTestID(), Height: 5, BlockID: ids.GenerateTestID()}
		m := chain.CanonicalVoteMessage(pos)
		build := func(sig func(int) []byte) int {
			var vs []chain.SignedVote
			for i := range r.vals {
				vs = append(vs, chain.SignedVote{NodeID: r.vals[i].id(), Accept: true, Signature: sig(i)})
			}
			qc, _ := chain.AssembleQuorumCert(pos, chain.Quasar, uint32(chain.SignerFloor(chain.Quasar, n)), vs)
			b, _ := qc.MarshalBinary()
			return len(b)
		}
		bl := build(func(i int) []byte { return r.blsSig(i, m) })
		pq := build(func(i int) []byte { return r.pqSig(i, m) })
		both := build(func(i int) []byte { return r.bothSig(i, m) })
		t.Logf("n=%d full-set cert: BLS %d B, ML-DSA %d B, BLS+ML-DSA %d B (%d%% of 2MiB)", n, bl, pq, both, both*100/(2<<20))
	}
}

// fakePChain is a P-chain VM that offers only the two lane methods.
type fakePChain struct {
	now  atomic.Pointer[time.Time]
	keys mapKeys
}

func (f *fakePChain) set(t time.Time) { f.now.Store(&t) }

func (f *fakePChain) LockedTimeAt(context.Context, uint64) (time.Time, error) {
	return *f.now.Load(), nil
}

func (f *fakePChain) PQKeyOf(id ids.NodeID, h uint64) ([]byte, bool) { return f.keys.PQKeyOf(id, h) }

type bare struct{}

func TestVoteLanes_PChainWiringReachesEveryPhase(t *testing.T) {
	vals := newVals(t, 5, 5, false)
	net := ids.GenerateTestID()
	pc := &fakePChain{keys: mapKeys{}}
	for _, v := range vals {
		pc.keys[v.id()] = v.pq.PublicKey.Bytes()
	}
	pc.set(t0)
	r := buildRig(t, net, 1337, vals, func(uint64) []val { return vals }, at(t0))

	m := newTestManager(t, nil, false, false)
	m.NodeID, m.StakingBLSKey, m.StakingMLDSASigner = vals[0].id(), vals[0].bls.sk, vals[0].pq

	// Not wired: a schedule refuses to start.
	m.publishPQLane(bare{})
	if _, _, err := m.voteLanes(sched, r.rules.state, net, r.ver.bls, r.stake); !errors.Is(err, ErrLaneNoClock) {
		t.Fatalf("unwired P-chain: %v", err)
	}
	// Wired: the same call passes and the lane follows the P-chain's time.
	m.publishPQLane(pc)
	v, s, err := m.voteLanes(sched, r.rules.state, net, r.ver.bls, r.stake)
	if err != nil {
		t.Fatal(err)
	}
	msg := r.msg()
	both, _ := s.SignVote(msg)
	blsOnly := r.blsSig(0, msg)
	pqOnly := vals[0].pq
	pqSig, _ := newMLDSAVoteSigner(pqOnly, vals[0].id(), net, 1337).SignVote(msg)
	dv := v.(*dualVoteVerifier)
	for _, c := range []struct {
		name         string
		at           time.Time
		blsOK, pqOK  error
		stakeSigners int
	}{
		{"before PQ", t0, nil, ErrPQNotActive, 5},
		{"at PQ", tPQ, nil, nil, 5},
		{"at sunset", tSunset, ErrClassicalSunset, nil, 5},
	} {
		pc.set(c.at)
		dv.rules.cache = nil
		if err := dv.Verify(vals[0].id(), msg, blsOnly, 7); !errors.Is(err, c.blsOK) {
			t.Fatalf("%s BLS: %v", c.name, err)
		}
		if err := dv.Verify(vals[0].id(), msg, pqSig, 7); !errors.Is(err, c.pqOK) {
			t.Fatalf("%s ML-DSA: %v", c.name, err)
		}
		if err := dv.Verify(vals[0].id(), msg, both, 7); err != nil {
			t.Fatalf("%s own vote: %v", c.name, err)
		}
		if n := r.stake.SignerCount(7); n != c.stakeSigners {
			t.Fatalf("%s signers: %d", c.name, n)
		}
	}
}
