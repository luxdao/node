// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chains

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/luxfi/consensus/engine/chain"
	"github.com/luxfi/crypto/bls"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	validators "github.com/luxfi/validators"
	"github.com/luxfi/validators/validatorstest"

	"github.com/luxfi/node/upgrade"
)

var (
	t0      = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	tPQ     = t0.Add(24 * time.Hour)
	tSunset = t0.Add(48 * time.Hour)
	sched   = upgrade.Schedule{PQ: tPQ, Sunset: tSunset}
)

type fixedClock struct{ t time.Time }

func (c *fixedClock) TimeAt(context.Context, uint64) (time.Time, bool) { return c.t, !c.t.IsZero() }

type mapKeys map[ids.NodeID][]byte

func (m mapKeys) PQKeyOf(id ids.NodeID, _ uint64) ([]byte, bool) { b, ok := m[id]; return b, ok }

type val struct {
	bls blsKey
	pq  *mldsa.PrivateKey // nil: BLS only
}

type rig struct {
	t      *testing.T
	net    ids.ID
	vals   []val
	clock  *fixedClock
	rules  *laneRules
	ver    *dualVoteVerifier
	stake  *validatorStakeSource
	height uint64
}

func newRig(t *testing.T, n, withPQ int, at time.Time) *rig {
	t.Helper()
	r := &rig{t: t, net: ids.GenerateTestID(), clock: &fixedClock{at}, height: 7}
	keys := mapKeys{}
	for i := 0; i < n; i++ {
		v := val{bls: newBLSKey(t)}
		if i < withPQ {
			k, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
			if err != nil {
				t.Fatal(err)
			}
			v.pq = k
			keys[v.bls.nodeID] = k.PublicKey.Bytes()
		}
		r.vals = append(r.vals, v)
	}
	state := validatorstest.NewTestState()
	state.GetValidatorSetF = func(_ context.Context, h uint64, net ids.ID) (map[ids.NodeID]*validators.GetValidatorOutput, error) {
		out := map[ids.NodeID]*validators.GetValidatorOutput{}
		if net != r.net || h != r.height {
			return out, nil
		}
		for _, v := range r.vals {
			out[v.bls.nodeID] = &validators.GetValidatorOutput{NodeID: v.bls.nodeID, PublicKey: v.bls.pkComp, Light: 1, Weight: 1}
		}
		return out, nil
	}
	r.rules = newLaneRules(state, r.net, sched, r.clock, keys)
	r.ver = newDualVoteVerifier(newBLSVoteVerifier(state, r.net), r.rules)
	r.stake = newValidatorStakeSource(state, r.net)
	r.stake.lanes = r.rules
	return r
}

func (r *rig) msg() []byte {
	return chain.CanonicalVoteMessage(chain.VotePosition{ChainID: ids.GenerateTestID(), Height: 5, BlockID: ids.GenerateTestID()})
}

func (r *rig) blsSig(i int, m []byte) []byte {
	return blsSigBytes(r.t, r.vals[i].bls, m)
}

func (r *rig) pqSig(i int, m []byte) []byte {
	s := newMLDSAVoteSigner(r.vals[i].pq, r.vals[i].bls.nodeID, r.net)
	sig, err := s.SignVote(m)
	if err != nil {
		r.t.Fatal(err)
	}
	return sig
}

func (r *rig) verify(i int, m, sig []byte) error {
	return r.ver.Verify(r.vals[i].bls.nodeID, m, sig, r.height)
}

func TestLanes_PhaseAcceptance(t *testing.T) {
	cases := []struct {
		name    string
		at      time.Time
		wantBLS error
		wantPQ  error
	}{
		{"before PQ", t0, nil, ErrPQNotActive},
		{"dual", tPQ.Add(time.Hour), nil, nil},
		{"after sunset", tSunset.Add(time.Hour), ErrClassicalSunset, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, 5, 5, c.at)
			m := r.msg()
			if err := r.verify(0, m, r.blsSig(0, m)); !errors.Is(err, c.wantBLS) {
				t.Fatalf("BLS lane: got %v want %v", err, c.wantBLS)
			}
			if err := r.verify(0, m, r.pqSig(0, m)); !errors.Is(err, c.wantPQ) {
				t.Fatalf("PQ lane: got %v want %v", err, c.wantPQ)
			}
		})
	}
}

func TestLanes_ForgedAndReplayedRejected(t *testing.T) {
	r := newRig(t, 5, 5, tPQ.Add(time.Hour))
	m := r.msg()
	sig := r.pqSig(0, m)

	// Another signer's identity.
	if err := r.verify(1, m, sig); !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("replay as another signer: %v", err)
	}
	// Another position: chain, height, round, block all live in the message.
	other := chain.CanonicalVoteMessage(chain.VotePosition{ChainID: ids.GenerateTestID(), Height: 6, BlockID: ids.GenerateTestID()})
	if err := r.verify(0, other, sig); !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("replay at another position: %v", err)
	}
	// Another network: same key and signer, different network id.
	otherNet := newMLDSAVoteSigner(r.vals[0].pq, r.vals[0].bls.nodeID, ids.GenerateTestID())
	foreign, _ := otherNet.SignVote(m)
	if err := r.verify(0, m, foreign); !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("replay across networks: %v", err)
	}
	// Bare ML-DSA over the message with no frame, and the peer-IP context.
	bare, _ := r.vals[0].pq.SignCtx(rand.Reader, m, []byte("lux-peer-signed-ip-v1"))
	if err := r.verify(0, m, bare); !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("cross-context signature: %v", err)
	}
	// Tampered signature.
	bad := append([]byte(nil), sig...)
	bad[10] ^= 1
	if err := r.verify(0, m, bad); !errors.Is(err, ErrBadPQSignature) {
		t.Fatalf("tampered: %v", err)
	}
	// Wrong length.
	if err := r.verify(0, m, sig[:100]); !errors.Is(err, ErrVoteSigLen) {
		t.Fatalf("length: %v", err)
	}
}

func TestLanes_NonValidatorAndKeylessRejected(t *testing.T) {
	r := newRig(t, 5, 4, tPQ.Add(time.Hour))
	m := r.msg()
	// Validator 4 has no registered PQ key; a signature from a stranger key fails.
	k, _ := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	sig, _ := newMLDSAVoteSigner(k, r.vals[4].bls.nodeID, r.net).SignVote(m)
	if err := r.verify(4, m, sig); !errors.Is(err, ErrNoPQKey) {
		t.Fatalf("keyless: %v", err)
	}
	// A key-holder outside the set.
	out := ids.GenerateTestNodeID()
	r.rules.keys = mapKeys{out: k.PublicKey.Bytes()}
	sig, _ = newMLDSAVoteSigner(k, out, r.net).SignVote(m)
	if err := r.ver.Verify(out, m, sig, r.height); !errors.Is(err, ErrNotValidator) {
		t.Fatalf("outsider: %v", err)
	}
}

func TestLanes_MixedLanesCountOncePerSigner(t *testing.T) {
	r := newRig(t, 5, 5, tPQ.Add(time.Hour))
	pos := chain.VotePosition{ChainID: ids.GenerateTestID(), Height: 5, BlockID: ids.GenerateTestID()}
	m := chain.CanonicalVoteMessage(pos)
	var votes []chain.SignedVote
	for i := range r.vals {
		sig := r.blsSig(i, m)
		if i%2 == 1 {
			sig = r.pqSig(i, m)
		}
		votes = append(votes, chain.SignedVote{NodeID: r.vals[i].bls.nodeID, Accept: true, Signature: sig})
	}
	qc, err := chain.AssembleQuorumCert(pos, chain.Quasar, uint32(chain.SignerFloor(chain.Quasar, 5)), votes)
	if err != nil {
		t.Fatal(err)
	}
	if err := qc.VerifyWeighted(r.ver, r.stake, r.height); err != nil {
		t.Fatalf("mixed-lane cert: %v", err)
	}
	// A duplicate signer in the other lane is not a second vote.
	dup := append(append([]chain.SignedVote(nil), qc.Votes...), chain.SignedVote{NodeID: qc.Votes[len(qc.Votes)-1].NodeID, Accept: true, Signature: r.blsSig(len(r.vals)-1, m)})
	cp := *qc
	cp.Votes = dup
	if err := cp.Verify(r.ver, r.height); !errors.Is(err, chain.ErrQCNotStrictlyIncreasing) {
		t.Fatalf("duplicate signer: %v", err)
	}
	// Signer accounting: five validators, each with both keys, count five.
	if n, s := r.stake.SignerCount(r.height), r.stake.SignerStake(r.height); n != 5 || s != 5 {
		t.Fatalf("dual accounting double counts: n=%d stake=%d", n, s)
	}
}

func TestLanes_SignerAccounting(t *testing.T) {
	// 6 validators, 4 hold a PQ key, all hold BLS.
	r := newRig(t, 6, 4, t0)
	if n := r.stake.SignerCount(r.height); n != 6 {
		t.Fatalf("classical: %d", n)
	}
	r.clock.t = tPQ.Add(time.Hour)
	r.rules.cache = nil
	if n := r.stake.SignerCount(r.height); n != 6 {
		t.Fatalf("dual: %d (a validator with either key counts once)", n)
	}
	// Sunset with only 4/6 = exactly 2/3 PQ stake: held at dual, never zero.
	r.clock.t = tSunset.Add(time.Hour)
	r.rules.cache = nil
	if n, s := r.stake.SignerCount(r.height), r.stake.SignerStake(r.height); n != 6 || s != 6 {
		t.Fatalf("sunset held: n=%d stake=%d", n, s)
	}
	// 5/6 PQ stake clears the hold: only PQ signers remain.
	r5 := newRig(t, 6, 5, tSunset.Add(time.Hour))
	if n := r5.stake.SignerCount(r5.height); n != 5 {
		t.Fatalf("sunset: %d", n)
	}
	// Nobody holds a PQ key: sunset is held and the floor stays where it was.
	r0 := newRig(t, 6, 0, tSunset.Add(time.Hour))
	if n := r0.stake.SignerCount(r0.height); n != 6 {
		t.Fatalf("no PQ keys, sunset must hold: %d", n)
	}
	m := r0.msg()
	if err := r0.verify(0, m, r0.blsSig(0, m)); err != nil {
		t.Fatalf("held sunset must keep BLS counting: %v", err)
	}
}

func TestLanes_ClockUnknownFailsClosed(t *testing.T) {
	r := newRig(t, 3, 3, time.Time{})
	m := r.msg()
	if err := r.verify(0, m, r.blsSig(0, m)); !errors.Is(err, ErrLaneClockUnknown) {
		t.Fatalf("got %v", err)
	}
	if r.stake.SignerCount(r.height) != 0 {
		t.Fatal("unknown clock must fail closed")
	}
}

func TestLanes_InertScheduleIsBLSOnly(t *testing.T) {
	r := newRig(t, 3, 3, time.Time{})
	r.rules.sched = upgrade.Schedule{}
	m := r.msg()
	if err := r.verify(0, m, r.blsSig(0, m)); err != nil {
		t.Fatal(err)
	}
	if err := r.verify(0, m, r.pqSig(0, m)); !errors.Is(err, ErrPQNotActive) {
		t.Fatal(err)
	}
}

func TestLanes_DeterministicAcrossNodes(t *testing.T) {
	a := newRig(t, 5, 3, tSunset.Add(time.Hour))
	b := newRig(t, 5, 3, tSunset.Add(time.Hour))
	// Same validators and keys on a second node: copy a's world into b.
	b.vals, b.net = a.vals, a.net
	keys := mapKeys{}
	for _, v := range a.vals {
		if v.pq != nil {
			keys[v.bls.nodeID] = v.pq.PublicKey.Bytes()
		}
	}
	b.rules.networkID, b.rules.keys, b.rules.cache = a.net, keys, nil
	b.rules.state, b.ver.bls.state, b.ver.bls.networkID = a.rules.state, a.rules.state, a.net
	b.stake.state, b.stake.networkID = a.rules.state, a.net
	m := a.msg()
	for i := range a.vals {
		for _, sig := range [][]byte{a.blsSig(i, m), pqOrNil(a, i, m)} {
			if sig == nil {
				continue
			}
			ea, eb := a.verify(i, m, sig), b.verify(i, m, sig)
			if (ea == nil) != (eb == nil) || !errors.Is(ea, eb) && ea != nil {
				t.Fatalf("validator %d diverges: %v vs %v", i, ea, eb)
			}
		}
	}
	if a.stake.SignerCount(a.height) != b.stake.SignerCount(b.height) || a.stake.SignerStake(a.height) != b.stake.SignerStake(b.height) {
		t.Fatal("signer accounting diverges")
	}
}

func pqOrNil(r *rig, i int, m []byte) []byte {
	if r.vals[i].pq == nil {
		return nil
	}
	return r.pqSig(i, m)
}

func TestLanes_ConcurrentVerify(t *testing.T) {
	r := newRig(t, 5, 5, tPQ.Add(time.Hour))
	m := r.msg()
	sigs := make([][]byte, 5)
	for i := range sigs {
		sigs[i] = r.pqSig(i, m)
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

func TestLaneSigner_LeadsByNothingUntilAfterLead(t *testing.T) {
	r := newRig(t, 1, 1, tPQ)
	b := newBLSVoteSigner(blsSignerFor(t, r.vals[0].bls))
	p := newMLDSAVoteSigner(r.vals[0].pq, r.vals[0].bls.nodeID, r.net)
	s := newLaneVoteSigner(b, p, sched)
	m := r.msg()
	for _, c := range []struct {
		now  time.Time
		want int
	}{{t0, 96}, {tPQ.Add(time.Minute), 96}, {tPQ.Add(upgrade.SignerLead), 3309}} {
		s.now = func() time.Time { return c.now }
		sig, err := s.SignVote(m)
		if err != nil || len(sig) != c.want {
			t.Fatalf("at %v: len %d err %v want %d", c.now, len(sig), err, c.want)
		}
	}
}

// TestLanes_Sizes measures what the lane adds to a vote and to a cert.
func TestLanes_Sizes(t *testing.T) {
	for _, n := range []int{5, 21} {
		r := newRig(t, n, n, tPQ.Add(time.Hour))
		pos := chain.VotePosition{ChainID: ids.GenerateTestID(), Height: 5, BlockID: ids.GenerateTestID()}
		m := chain.CanonicalVoteMessage(pos)
		var bv, pv []chain.SignedVote
		for i := range r.vals {
			bv = append(bv, chain.SignedVote{NodeID: r.vals[i].bls.nodeID, Accept: true, Signature: r.blsSig(i, m)})
			pv = append(pv, chain.SignedVote{NodeID: r.vals[i].bls.nodeID, Accept: true, Signature: r.pqSig(i, m)})
		}
		th := uint32(chain.SignerFloor(chain.Quasar, n))
		bq, _ := chain.AssembleQuorumCert(pos, chain.Quasar, th, bv)
		pq, _ := chain.AssembleQuorumCert(pos, chain.Quasar, th, pv)
		bb, _ := bq.MarshalBinary()
		pb, _ := pq.MarshalBinary()
		t.Logf("n=%d vote: BLS %d B -> ML-DSA %d B; cert(all %d voters): BLS %d B -> ML-DSA %d B; full-set ML-DSA cert %d%% of 2MiB",
			n, len(bq.Votes[0].Signature), len(pq.Votes[0].Signature), n, len(bb), len(pb), len(pb)*100/(2<<20))
	}
}

func blsSignerFor(t *testing.T, k blsKey) bls.Signer { return k.sk }

func blsSigBytes(t *testing.T, k blsKey, m []byte) []byte {
	t.Helper()
	sig, err := k.sk.Sign(m)
	if err != nil {
		t.Fatal(err)
	}
	return bls.SignatureToBytes(sig)
}
