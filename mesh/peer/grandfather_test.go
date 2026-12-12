// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package peer

import (
	"context"
	"crypto"
	"net"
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

func newGFStaker(t *testing.T, sunset uint64) *gfStaker {
	t.Helper()
	cert, err := staking.NewTLSCert()
	require.NoError(t, err)
	id, err := NewLocalIdentity(ids.EmptyNodeID)
	require.NoError(t, err)
	b, err := binding.Sign(gfNetwork, cert.PrivateKey.(crypto.Signer), cert.Leaf.Raw, packMLDSAPub(id.Public), sunset)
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
		id, key, err := RunPQHandshakeConn(acceptConn, cfg, b, true, time.Second, tlsOfDialer)
		out <- pqConnResult{id, key, err}
	}()
	_, _, _ = RunPQHandshakeConn(dialConn, cfg, a, false, time.Second, b.NodeID)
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

func TestGrandfatherHandshake_SunsetAndMigration(t *testing.T) {
	a, b := newGFStaker(t, 100), newGFStaker(t, 100)
	own := deriveStakingNodeID(t, a.id)
	state := struct {
		height   uint64
		migrated bool
		err      error
	}{height: 99}
	r := gfRoster(t, a, b)
	r.Attach(binding.Chain{
		Height: func(context.Context) (uint64, error) { return state.height, state.err },
		Validator: func(_ context.Context, _ uint64, id ids.NodeID) (bool, error) {
			return state.migrated && id == own, state.err
		},
	})

	require.NoError(t, gfHandshake(t, r, a.id, b.id, a.nodeID).err, "in force")

	state.height = 100
	got := gfHandshake(t, r, a.id, b.id, a.nodeID)
	require.ErrorContains(t, got.err, "its ML-DSA key resolves to "+own.String(), "sunset: the key is only its own NodeID")

	state.height, state.migrated = 5, true
	got = gfHandshake(t, r, a.id, b.id, a.nodeID)
	require.ErrorContains(t, got.err, "its ML-DSA key resolves to "+own.String(), "migrated: the key is its own validator")

	// A migrated key speaking as itself is accepted.
	a.id.NodeID = own
	got = gfHandshake(t, r, a.id, b.id, own)
	require.NoError(t, got.err)
	require.Equal(t, own, got.nodeID)

	// A chain that cannot answer refuses; it does not guess.
	a.id.NodeID = a.nodeID
	state.migrated, state.err = false, context.DeadlineExceeded
	got = gfHandshake(t, r, a.id, b.id, a.nodeID)
	require.ErrorContains(t, got.err, "resolve NodeID of peer ML-DSA key")
}
