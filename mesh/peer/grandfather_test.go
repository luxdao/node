// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package peer

import (
	"context"
	"crypto"
	"github.com/luxfi/node/staking/binding/bindingtest"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/mesh/kem"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
)

const gfNetwork = uint32(1)

// gfStaker is a genesis staker: a certificate, its NodeID, and the ML-DSA
// identity bound to that NodeID. The handshake identity speaks as the
// certificate NodeID, as a grandfathered node does.
type gfStaker struct {
	nodeID  ids.NodeID
	id      *LocalIdentity
	binding binding.Binding
}

func newGFStaker(t *testing.T, sunset int64) *gfStaker {
	t.Helper()
	cert, err := staking.NewTLSCert()
	require.NoError(t, err)
	id, err := NewLocalIdentity(ids.EmptyNodeID)
	require.NoError(t, err)
	b, err := binding.Sign(gfNetwork, bindingtest.Genesis, cert.PrivateKey.(crypto.Signer), cert.Leaf.Raw, packMLDSAPub(id.Public), sunset)
	require.NoError(t, err)
	id.NodeID = b.NodeID
	return &gfStaker{nodeID: b.NodeID, id: id, binding: *b}
}

func gfRoster(t *testing.T, ss ...*gfStaker) *binding.Roster {
	t.Helper()
	bs := make([]binding.Binding, len(ss))
	for i, s := range ss {
		bs[i] = s.binding
	}
	r, err := binding.NewRoster(gfNetwork, bs)
	require.NoError(t, err)
	require.NoError(t, r.Pin(bindingtest.Genesis))
	return r
}

// gfHandshake runs the dialer (a) against the acceptor (b). Each side sees the
// other's TLS certificate NodeID as tlsOfOther. It returns what the ACCEPTOR
// concluded about the dialer, which is where a claim is checked.
func gfHandshake(t *testing.T, roster *binding.Roster, a, b *LocalIdentity, tlsOfDialer ids.NodeID) pqConnResult {
	t.Helper()
	var chainID [chainIDSize]byte
	cfg := pqTestConfig(chainID, kem.KeyExchangeMLKEM768)
	cfg.Roster = roster

	dialConn, acceptConn := net.Pipe()
	defer dialConn.Close()
	defer acceptConn.Close()
	out := make(chan pqConnResult, 1)
	go func() {
		defer acceptConn.Close()
		id, key, err := RunPQHandshakeConn(acceptConn, cfg, b, true, time.Second, tlsOfDialer, nil)
		out <- pqConnResult{id, key, err}
	}()
	_, _, _ = RunPQHandshakeConn(dialConn, cfg, a, false, time.Second, b.NodeID, nil)
	return <-out
}

func TestGrandfatherHandshake_BoundKeySpeaksAsCertificateNodeID(t *testing.T) {
	a, b := newGFStaker(t, 100), newGFStaker(t, 100)
	got := gfHandshake(t, gfRoster(t, a, b), a.id, b.id, a.nodeID)
	require.NoError(t, got.err)
	require.Equal(t, a.nodeID, got.nodeID)
}

// A key the roster does not name claims a staker's NodeID: there is no
// binding, so the key resolves to its own NodeID and the claim fails on it.
func TestGrandfatherHandshake_UnboundKeyCannotClaimAStaker(t *testing.T) {
	victim, b := newGFStaker(t, 100), newGFStaker(t, 100)
	attacker := boundIdentity(t)
	attacker.NodeID = victim.nodeID
	got := gfHandshake(t, gfRoster(t, victim, b), attacker, b.id, victim.nodeID)
	require.ErrorContains(t, got.err, "identity binding failed")
	require.ErrorContains(t, got.err, "its ML-DSA key resolves to")
}

// The ML-DSA key and binding without the certificate key: the connection's
// TLS certificate is not the one the NodeID is the hash of.
func TestGrandfatherHandshake_BoundKeyWithAnotherCertificateRefused(t *testing.T) {
	a, b := newGFStaker(t, 100), newGFStaker(t, 100)
	thiefCert := ids.GenerateTestNodeID()
	got := gfHandshake(t, gfRoster(t, a, b), a.id, b.id, thiefCert)
	require.ErrorContains(t, got.err, "presented the certificate of")
}

// A bound key may not also be its own NodeID while the binding stands.
func TestGrandfatherHandshake_BoundKeyCannotClaimItsOwnNodeID(t *testing.T) {
	a, b := newGFStaker(t, 100), newGFStaker(t, 100)
	own := deriveStakingNodeID(t, a.id)
	a.id.NodeID = own
	got := gfHandshake(t, gfRoster(t, a, b), a.id, b.id, own)
	require.ErrorContains(t, got.err, "its ML-DSA key resolves to "+a.nodeID.String())
}

// Without the roster a bound key is a stranger claiming a NodeID it does not
// derive: no node is grandfathered by accident.
func TestGrandfatherHandshake_NoRosterNoGrandfathering(t *testing.T) {
	a, b := newGFStaker(t, 100), newGFStaker(t, 100)
	got := gfHandshake(t, nil, a.id, b.id, a.nodeID)
	require.ErrorContains(t, got.err, "its ML-DSA key resolves to")
}

func TestGrandfatherHandshake_Sunset(t *testing.T) {
	a, b := newGFStaker(t, 100), newGFStaker(t, 100)
	own := deriveStakingNodeID(t, a.id)
	var now atomic.Int64
	now.Store(99)
	r := gfRoster(t, a, b)
	r.Attach(bindingtest.Chain(r, func() time.Time { return bindingtest.Unix(now.Load()) }, func() bool { return false }))

	require.NoError(t, gfHandshake(t, r, a.id, b.id, a.nodeID).err, "in force")

	now.Store(100)
	got := gfHandshake(t, r, a.id, b.id, a.nodeID)
	require.ErrorContains(t, got.err, "its ML-DSA key resolves to "+own.String(), "sunset: the key is only its own NodeID")

	// After sunset the key speaks as itself.
	a.id.NodeID = own
	got = gfHandshake(t, r, a.id, b.id, own)
	require.NoError(t, got.err)
	require.Equal(t, own, got.nodeID)

	// While a third of the stake is still bound the sunset does not fire.
	a.id.NodeID = a.nodeID
	r2 := gfRoster(t, a, b)
	r2.Attach(bindingtest.Chain(r2, func() time.Time { return bindingtest.Unix(5000) }, func() bool { return true }))
	require.NoError(t, gfHandshake(t, r2, a.id, b.id, a.nodeID).err)

	// A chain that cannot answer refuses a bound key; it does not guess...
	r3 := gfRoster(t, a, b)
	c := bindingtest.Chain(r3, func() time.Time { return bindingtest.Unix(5000) }, func() bool { return false })
	c.Stake = func(context.Context, uint64) (map[ids.NodeID]uint64, error) { return nil, context.DeadlineExceeded }
	r3.Attach(c)
	got = gfHandshake(t, r3, a.id, b.id, a.nodeID)
	require.ErrorContains(t, got.err, "resolve NodeID of peer ML-DSA key")

	// ...and does not refuse anyone else.
	stranger := boundIdentity(t)
	require.NoError(t, gfHandshake(t, r3, stranger, b.id, ids.GenerateTestNodeID()).err)
}

// Staking a validator under a key's own NodeID proves nothing about the key, so
// it cannot end a binding: nothing about the chain's validator set is asked.
func TestGrandfatherHandshake_StakingUnderTheKeysNodeIDDoesNotEndTheBinding(t *testing.T) {
	a, b := newGFStaker(t, 100), newGFStaker(t, 100)
	r := gfRoster(t, a, b)
	r.Attach(bindingtest.Chain(r, func() time.Time { return bindingtest.Unix(5) }, func() bool { return false }))
	got := gfHandshake(t, r, a.id, b.id, a.nodeID)
	require.NoError(t, got.err)
	require.Equal(t, a.nodeID, got.nodeID)
}
