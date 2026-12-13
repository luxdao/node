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
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
	"github.com/luxfi/node/staking"
)

const testNet = uint32(1)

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

func sign(t testing.TB, c *tls.Certificate, pub []byte, sunset uint64) *Binding {
	t.Helper()
	b, err := Sign(testNet, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, pub, sunset)
	require.NoError(t, err)
	return b
}

func TestSignVerify(t *testing.T) {
	c, id := staker(t)
	pub := mldsaPub(t)
	b := sign(t, c, pub, 1000)
	require.Equal(t, id, b.NodeID)
	require.NoError(t, b.Verify(testNet))
}

// The staker keys on mainnet include RSA; the binding must hold for both.
func TestSignVerifyRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(0), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<33, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	b, err := Sign(testNet, key, der, mldsaPub(t), 5)
	require.NoError(t, err)
	require.NoError(t, b.Verify(testNet))
}

// A binding signed for one network is not a binding on another.
func TestReplayAcrossNetworks(t *testing.T) {
	c, _ := staker(t)
	b := sign(t, c, mldsaPub(t), 1000)
	require.Error(t, b.Verify(testNet+1))
	b.NetworkID = testNet + 1 // relabel without re-signing
	require.ErrorIs(t, b.Verify(testNet+1), ErrBadSignature)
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
		require.Error(t, b.Verify(testNet), name)
	}
}

// An attacker with the victim's public certificate but another key cannot
// bind their ML-DSA key to the victim's NodeID.
func TestForgeWithoutCertificateKey(t *testing.T) {
	victim, victimID := staker(t)
	attacker, _ := staker(t)
	b, err := Sign(testNet, attacker.PrivateKey.(crypto.Signer), victim.Leaf.Raw, mldsaPub(t), 1000)
	require.ErrorIs(t, err, ErrBadSignature)
	require.Nil(t, b)

	// Hand-built: victim's NodeID and cert, attacker's signature over the message.
	forged := &Binding{NetworkID: testNet, NodeID: victimID, MLDSA: mldsaPub(t), Sunset: 1000, Cert: victim.Leaf.Raw}
	own := sign(t, attacker, forged.MLDSA, 1000)
	forged.Sig = own.Sig
	require.ErrorIs(t, forged.Verify(testNet), ErrBadSignature)
}

func TestMalformedKey(t *testing.T) {
	c, _ := staker(t)
	_, err := Sign(testNet, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, []byte("short"), 1)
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

func TestResolve(t *testing.T) {
	ctx := context.Background()
	c, id := staker(t)
	pub := mldsaPub(t)
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pub)
	require.NoError(t, err)
	r, err := NewRoster(testNet, []Binding{*sign(t, c, pub, 100)})
	require.NoError(t, err)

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

	height := uint64(10)
	var heightErr error
	asked := 0
	r.Attach(func(context.Context) (uint64, error) { asked++; return height, heightErr })

	got, gf, _ = r.Resolve(ctx, pub)
	require.True(t, gf)
	require.Equal(t, id, got)

	// The sunset passes: the key is only its own NodeID.
	height = 100
	got, gf, _ = r.Resolve(ctx, pub)
	require.False(t, gf)
	require.Equal(t, own, got)
	height = 99
	got, gf, _ = r.Resolve(ctx, pub)
	require.True(t, gf)
	require.Equal(t, id, got)

	// A block answers at its own height, not the node's.
	got, gf, _ = r.ResolveAt(ctx, pub, 99)
	require.True(t, gf)
	require.Equal(t, id, got)
	got, gf, _ = r.ResolveAt(ctx, pub, 100)
	require.False(t, gf)
	require.Equal(t, own, got)

	// The chain is asked about a bound key and about no one else.
	asked = 0
	heightErr = errors.New("boom")
	got, gf, err = r.Resolve(ctx, stranger)
	require.NoError(t, err)
	require.False(t, gf)
	require.Equal(t, strangerOwn, got)
	require.Zero(t, asked)
	_, _, err = r.Resolve(ctx, pub)
	require.ErrorIs(t, err, heightErr)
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

	require.Equal(t, map[ids.NodeID]uint64{aID: 100, bID: 200}, r1.Sunsets())
	var nilr *Roster
	require.Equal(t, [32]byte{}, nilr.Digest())
	require.Empty(t, nilr.Sunsets())
}

func TestSunsetMustBeAHeight(t *testing.T) {
	c, _ := staker(t)
	_, err := Sign(testNet, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, mldsaPub(t), MaxSunset+1)
	require.ErrorIs(t, err, ErrSunsetTooFar)
	_, err = Sign(testNet, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, mldsaPub(t), MaxSunset)
	require.NoError(t, err)
}
