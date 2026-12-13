// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package binding

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
	"github.com/luxfi/node/staking"
)

const testNet = uint32(1)

var testGenesis = [32]byte{7}

func staker(t testing.TB) (*tls.Certificate, ids.NodeID) {
	t.Helper()
	c, err := staking.NewTLSCert()
	require.NoError(t, err)
	return c, ids.NodeIDFromCert(&ids.Certificate{Raw: c.Leaf.Raw, PublicKey: c.Leaf.PublicKey})
}

func mldsaPub(t testing.TB) []byte {
	t.Helper()
	k, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	return k.PublicKey.Bytes()
}

func sign(t testing.TB, c *tls.Certificate, pub []byte, sunset int64) *Binding {
	t.Helper()
	b, err := Sign(testNet, testGenesis, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, pub, sunset)
	require.NoError(t, err)
	return b
}

func TestSignVerify(t *testing.T) {
	c, id := staker(t)
	pub := mldsaPub(t)
	b := sign(t, c, pub, 1000)
	require.Equal(t, id, b.NodeID)
	require.NoError(t, b.Verify(testNet, testGenesis))
}

// The staker keys on mainnet include RSA; the binding must hold for both.
func TestSignVerifyRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<33, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	b, err := Sign(testNet, testGenesis, key, der, mldsaPub(t), 5)
	require.NoError(t, err)
	require.NoError(t, b.Verify(testNet, testGenesis))
}

// A binding signed for one network is not a binding on another.
func TestReplayAcrossNetworks(t *testing.T) {
	c, _ := staker(t)
	b := sign(t, c, mldsaPub(t), 1000)
	require.Error(t, b.Verify(testNet+1, testGenesis))
	b.NetworkID = testNet + 1 // relabel without re-signing
	require.ErrorIs(t, b.Verify(testNet+1, testGenesis), ErrBadSignature)
}

// No signed field can change without the certificate key.
func TestTamper(t *testing.T) {
	c, _ := staker(t)
	other, otherID := staker(t)
	pub := mldsaPub(t)
	for name, mutate := range map[string]func(*Binding){
		"key":       func(b *Binding) { b.MLDSA = mldsaPub(t) },
		"sunset":    func(b *Binding) { b.Sunset++ },
		"nodeID":    func(b *Binding) { b.NodeID = otherID },
		"sig":       func(b *Binding) { b.Sig[len(b.Sig)-1] ^= 1 },
		"cert":      func(b *Binding) { b.Cert = other.Leaf.Raw },
		"no sig":    func(b *Binding) { b.Sig = nil },
		"no sunset": func(b *Binding) { b.Sunset = 0 },
	} {
		b := sign(t, c, pub, 1000)
		mutate(b)
		require.Error(t, b.Verify(testNet, testGenesis), name)
	}
}

// An attacker with the victim's public certificate but another key cannot
// bind their ML-DSA key to the victim's NodeID.
func TestForgeWithoutCertificateKey(t *testing.T) {
	victim, victimID := staker(t)
	attacker, _ := staker(t)
	b, err := Sign(testNet, testGenesis, attacker.PrivateKey.(crypto.Signer), victim.Leaf.Raw, mldsaPub(t), 1000)
	require.ErrorIs(t, err, ErrBadSignature)
	require.Nil(t, b)

	// Hand-built: victim's NodeID and cert, attacker's signature over the message.
	forged := &Binding{NetworkID: testNet, Genesis: testGenesis, NodeID: victimID, MLDSA: mldsaPub(t), Sunset: 1000, Cert: victim.Leaf.Raw}
	own := sign(t, attacker, forged.MLDSA, 1000)
	forged.Sig = own.Sig
	require.ErrorIs(t, forged.Verify(testNet, testGenesis), ErrBadSignature)
}

func TestMalformedKey(t *testing.T) {
	c, _ := staker(t)
	_, err := Sign(testNet, testGenesis, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, []byte("short"), 1)
	require.ErrorIs(t, err, ErrBadKey)
}

func TestRoster(t *testing.T) {
	a, aID := staker(t)
	b, bID := staker(t)
	pa, pb := mldsaPub(t), mldsaPub(t)
	ba, bb := sign(t, a, pa, 1000), sign(t, b, pb, 1000)

	r, err := NewRoster(testNet, []Binding{*ba, *bb})
	require.NoError(t, err)
	require.Equal(t, 2, r.Len())

	t.Run("two keys, one NodeID", func(t *testing.T) {
		second := sign(t, a, mldsaPub(t), 1000) // validly signed by the real staker
		_, err := NewRoster(testNet, []Binding{*ba, *second})
		require.ErrorIs(t, err, ErrDuplicateNodeID)
	})
	t.Run("one key, two NodeIDs", func(t *testing.T) {
		shared := sign(t, b, pa, 1000)
		_, err := NewRoster(testNet, []Binding{*ba, *shared})
		require.ErrorIs(t, err, ErrDuplicateKey)
	})
	t.Run("wrong network", func(t *testing.T) {
		_, err := NewRoster(testNet+1, []Binding{*ba})
		require.Error(t, err)
	})
	t.Run("restrict to genesis stakers", func(t *testing.T) {
		require.NoError(t, r.Restrict(set.Of(aID, bID)))
		require.ErrorIs(t, r.Restrict(set.Of(aID)), ErrNotAStaker)
	})
	t.Run("nil roster binds nothing", func(t *testing.T) {
		var nilr *Roster
		id, gf, err := nilr.Resolve(context.Background(), pa)
		require.NoError(t, err)
		require.False(t, gf)
		own, _, _ := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pa)
		require.Equal(t, own, id)
		require.NoError(t, nilr.Restrict(nil))
	})
}

// testChain is a P-chain at a settable second whose stake is the roster's
// stakers plus, unless held, one validator that makes them under a fifth.
type testChain struct {
	now      atomic.Int64
	held     atomic.Bool
	asked    atomic.Int64
	stakeErr error
}

func (c *testChain) chain(r *Roster) Chain {
	return Chain{
		Time:   func(context.Context) (time.Time, error) { return time.Unix(c.now.Load(), 0), nil },
		Height: func(context.Context) (uint64, error) { return uint64(c.now.Load()), nil },
		Stake: func(context.Context, uint64) (map[ids.NodeID]uint64, error) {
			c.asked.Add(1)
			if c.stakeErr != nil {
				return nil, c.stakeErr
			}
			out := map[ids.NodeID]uint64{}
			for id := range r.Sunsets() {
				out[id] = 1
			}
			if !c.held.Load() {
				for i := range 3*len(out) + 3 {
					out[ids.BuildTestNodeID([]byte{0xff, byte(i)})] = 1000
				}
			}
			return out, nil
		},
	}
}

func TestResolve(t *testing.T) {
	ctx := context.Background()
	c, id := staker(t)
	pub := mldsaPub(t)
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pub)
	require.NoError(t, err)
	r, err := NewRoster(testNet, []Binding{*sign(t, c, pub, 100)})
	require.NoError(t, err)

	// A roster that has not been checked against a genesis resolves nothing.
	_, _, err = r.Resolve(ctx, pub)
	require.ErrorIs(t, err, ErrUnpinned)
	require.ErrorIs(t, r.Pin([32]byte{1}), ErrWrongGenesis)
	require.NoError(t, r.Pin(testGenesis))

	stranger := mldsaPub(t)
	strangerOwn, _, _ := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, stranger)

	bound, ok := r.Bound(pub)
	require.True(t, ok)
	require.Equal(t, id, bound)
	_, ok = r.Bound(stranger)
	require.False(t, ok)
	key, ok := r.Key(id)
	require.True(t, ok)
	require.Equal(t, pub, key)

	got, gf, err := r.Resolve(ctx, pub) // no chain yet: live
	require.NoError(t, err)
	require.True(t, gf)
	require.Equal(t, id, got)

	tc := &testChain{}
	tc.now.Store(10)
	r.Attach(tc.chain(r))

	got, gf, _ = r.Resolve(ctx, pub)
	require.True(t, gf)
	require.Equal(t, id, got)

	// The sunset passes and the bound stake is under a fifth: the key is only
	// its own NodeID.
	tc.now.Store(100)
	got, gf, _ = r.Resolve(ctx, pub)
	require.False(t, gf)
	require.Equal(t, own, got)
	tc.now.Store(99)
	got, gf, _ = r.Resolve(ctx, pub)
	require.True(t, gf)
	require.Equal(t, id, got)

	// A block answers at its own time and height, not the node's.
	got, gf, _ = r.ResolveAt(ctx, pub, time.Unix(99, 0), 99)
	require.True(t, gf)
	require.Equal(t, id, got)
	got, gf, _ = r.ResolveAt(ctx, pub, time.Unix(100, 0), 100)
	require.False(t, gf)
	require.Equal(t, own, got)

	// Past the sunset, the binding is kept while more than a tenth of the stake is bound.
	tc.held.Store(true)
	r2, _ := NewRoster(testNet, []Binding{*sign(t, c, pub, 100)})
	require.NoError(t, r2.Pin(testGenesis))
	r2.Attach(tc.chain(r2))
	got, gf, err = r2.ResolveAt(ctx, pub, time.Unix(5000, 0), 5000)
	require.NoError(t, err)
	require.True(t, gf)
	require.Equal(t, id, got)

	// The chain is asked about a bound key and about no one else.
	tc.asked.Store(0)
	tc.stakeErr = errors.New("boom")
	got, gf, err = r.Resolve(ctx, stranger)
	require.NoError(t, err)
	require.False(t, gf)
	require.Equal(t, strangerOwn, got)
	require.Zero(t, tc.asked.Load())
	_, _, err = r.ResolveAt(ctx, pub, time.Unix(5000, 0), 6000)
	require.ErrorIs(t, err, tc.stakeErr)
}

// The sunset is held while the bound stake is over a tenth, or while the seats
// left would not clear the voter count.
func TestHeldThreshold(t *testing.T) {
	ctx := context.Background()
	var bs []Binding
	for range 2 {
		c, _ := staker(t)
		bs = append(bs, *sign(t, c, mldsaPub(t), 100))
	}
	r, err := NewRoster(testNet, bs)
	require.NoError(t, err)
	var bound []ids.NodeID
	for id := range r.Sunsets() {
		bound = append(bound, id)
	}
	for i, tc := range []struct {
		boundW  uint64 // weight of each bound seat
		others  int    // other seats, each of weight 1000
		boundNo int    // bound seats still staked
		held    bool
	}{
		{1, 6, 1, false},  // 1/7 seats bound, tiny stake: fires
		{1, 3, 1, true},   // 4 seats left of 4 needed+1: held by count
		{800, 6, 1, true}, // under the count rule but over a tenth of stake: held
		{1, 8, 2, false},  // 2 bound of 10, 8 left >= 8
		{1, 7, 2, true},   // 2 bound of 9, 7 left < 8
		{1, 0, 0, false},  // no bound seat stakes: nothing to hold
	} {
		r.Attach(Chain{
			Time:   func(context.Context) (time.Time, error) { return time.Unix(1, 0), nil },
			Height: func(context.Context) (uint64, error) { return 1, nil },
			Stake: func(context.Context, uint64) (map[ids.NodeID]uint64, error) {
				out := map[ids.NodeID]uint64{}
				for _, id := range bound[:tc.boundNo] {
					out[id] = tc.boundW
				}
				for j := range tc.others {
					out[ids.BuildTestNodeID([]byte{0xee, byte(j)})] = 1000
				}
				return out, nil
			},
		})
		r.snaps = nil
		held, _, err := r.Held(ctx, uint64(i))
		require.NoError(t, err)
		require.Equal(t, tc.held, held, "%+v", tc)
	}
}

// A bound NodeID that holds no stake has left: its key speaks as itself, so
// stake that moved to the key's own NodeID can vote. An empty validator set
// says nothing.
func TestBoundNodeIDWithNoStakeReleasesItsKey(t *testing.T) {
	ctx := context.Background()
	c, id := staker(t)
	pub := mldsaPub(t)
	own, _, _ := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pub)
	r, err := NewRoster(testNet, []Binding{*sign(t, c, pub, 1_000)})
	require.NoError(t, err)
	require.NoError(t, r.Pin(testGenesis))
	stake := map[ids.NodeID]uint64{ids.BuildTestNodeID([]byte("x")): 5}
	r.Attach(Chain{
		Time:   func(context.Context) (time.Time, error) { return time.Unix(1, 0), nil },
		Height: func(context.Context) (uint64, error) { return 1, nil },
		Stake:  func(context.Context, uint64) (map[ids.NodeID]uint64, error) { return stake, nil },
	})
	got, gf, err := r.ResolveAt(ctx, pub, time.Unix(1, 0), 1)
	require.NoError(t, err)
	require.False(t, gf, "before the sunset, the bound NodeID holds nothing: the key is its own")
	require.Equal(t, own, got)

	stake[id] = 7
	got, gf, _ = r.ResolveAt(ctx, pub, time.Unix(1, 0), 2)
	require.True(t, gf)
	require.Equal(t, id, got)

	got, gf, _ = r.ResolveAt(ctx, pub, time.Unix(1, 0), 3) // still staked at 3
	require.True(t, gf)
	require.Equal(t, id, got)
	delete(stake, id)
	got, gf, _ = r.ResolveAt(ctx, pub, time.Unix(1, 0), 4)
	require.False(t, gf)
	require.Equal(t, own, got)

	empty := map[ids.NodeID]uint64{}
	stake = empty
	got, gf, _ = r.ResolveAt(ctx, pub, time.Unix(1, 0), 5)
	require.True(t, gf, "an empty validator set is no information")
	require.Equal(t, id, got)
}

// Five equal genesis validators migrate one at a time by reusing their bound
// keys: each step leaves the chain able to finalize.
func TestMigrationSequenceKeepsQuorum(t *testing.T) {
	ctx := context.Background()
	var bs []Binding
	var pubs [][]byte
	var gids, owns []ids.NodeID
	for range 5 {
		c, id := staker(t)
		pub := mldsaPub(t)
		own, _, _ := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pub)
		bs = append(bs, *sign(t, c, pub, 100))
		pubs, gids, owns = append(pubs, pub), append(gids, id), append(owns, own)
	}
	r, err := NewRoster(testNet, bs)
	require.NoError(t, err)
	require.NoError(t, r.Pin(testGenesis))
	stake := map[ids.NodeID]uint64{}
	for _, id := range gids {
		stake[id] = 100
	}
	r.Attach(Chain{
		Time:   func(context.Context) (time.Time, error) { return time.Unix(1, 0), nil },
		Height: func(context.Context) (uint64, error) { return 1, nil },
		Stake:  func(context.Context, uint64) (map[ids.NodeID]uint64, error) { return stake, nil },
	})
	h := uint64(0)
	// The votes the chain sees: each key votes as the NodeID it resolves to,
	// and counts only if that NodeID holds stake.
	voters := func(at time.Time) int {
		h++
		n := 0
		for _, pub := range pubs {
			id, _, err := r.ResolveAt(ctx, pub, at, h)
			require.NoError(t, err)
			if stake[id] > 0 {
				n++
			}
		}
		return n
	}
	for _, at := range []time.Time{time.Unix(50, 0), time.Unix(500, 0)} { // before and after the sunset
		for i := range 5 {
			require.Equal(t, 5, voters(at), "before migrating validator %d at %v", i, at)
			// The stake moves to the key's own NodeID.
			stake[owns[i]] = 100
			delete(stake, gids[i])
			require.GreaterOrEqual(t, voters(at), 4, "after moving validator %d at %v", i, at)
			// Put it back for the next pass.
			delete(stake, owns[i])
			stake[gids[i]] = 100
		}
		for i := range 5 { // all five migrated
			stake[owns[i]] = 100
			delete(stake, gids[i])
		}
		require.Equal(t, 5, voters(at), "all migrated at %v", at)
		for i := range 5 {
			delete(stake, owns[i])
			stake[gids[i]] = 100
		}
	}
}

func TestDigestAndSunsets(t *testing.T) {
	a, aID := staker(t)
	b, bID := staker(t)
	ba, bb := sign(t, a, mldsaPub(t), 100), sign(t, b, mldsaPub(t), 200)
	r1, err := NewRoster(testNet, []Binding{*ba, *bb})
	require.NoError(t, err)
	r2, err := NewRoster(testNet, []Binding{*bb, *ba}) // order is not part of it
	require.NoError(t, err)
	require.Equal(t, r1.Digest(), r2.Digest())
	require.NotEqual(t, [32]byte{}, r1.Digest())

	// A different key, or a different sunset, is a different roster.
	other := sign(t, a, mldsaPub(t), 100)
	r3, err := NewRoster(testNet, []Binding{*other, *bb})
	require.NoError(t, err)
	require.NotEqual(t, r1.Digest(), r3.Digest())
	later := sign(t, a, ba.MLDSA, 101)
	r4, err := NewRoster(testNet, []Binding{*later, *bb})
	require.NoError(t, err)
	require.NotEqual(t, r1.Digest(), r4.Digest())

	require.Equal(t, map[ids.NodeID]time.Time{aID: time.Unix(100, 0).UTC(), bID: time.Unix(200, 0).UTC()}, r1.Sunsets())
	var nilr *Roster
	require.Equal(t, [32]byte{}, nilr.Digest())
	require.Empty(t, nilr.Sunsets())
}

func TestSunsetMustBeATime(t *testing.T) {
	c, _ := staker(t)
	_, err := Sign(testNet, testGenesis, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, mldsaPub(t), MaxSunset+1)
	require.ErrorIs(t, err, ErrSunsetTooFar)
	_, err = Sign(testNet, testGenesis, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, mldsaPub(t), MaxSunset)
	require.NoError(t, err)
}

// A binding made for one genesis is not valid for another.
func TestBindingIsForOneGenesis(t *testing.T) {
	c, _ := staker(t)
	b := sign(t, c, mldsaPub(t), 1000)
	require.ErrorIs(t, b.Verify(testNet, [32]byte{9}), ErrWrongGenesis)
	b.Genesis = [32]byte{9} // relabel without re-signing
	require.ErrorIs(t, b.Verify(testNet, [32]byte{9}), ErrBadSignature)
}
