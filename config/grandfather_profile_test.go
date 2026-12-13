// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package config

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-json-experiment/json"
	"github.com/stretchr/testify/require"

	consensusconfig "github.com/luxfi/consensus/config"
	"github.com/luxfi/crypto/mldsa"
	genesiscfg "github.com/luxfi/genesis/pkg/genesis"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/config/node"
	"github.com/luxfi/node/genesis/builder"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
	"github.com/luxfi/node/vms/proposervm/block"
)

// A network's profile alone decides what a staker-bindings field means. These
// tests drive the same two calls the node makes: parse at staking-config time,
// settle once the genesis profile is known.
func TestGrandfatherProfile(t *testing.T) {
	const netID = 2
	staker, err := staking.NewTLSCert()
	require.NoError(t, err)
	key, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	pub := key.PublicKey.Bytes()
	b, err := binding.Sign(netID, [32]byte{}, staker.PrivateKey.(crypto.Signer), staker.Leaf.Raw, pub, 1000)
	require.NoError(t, err)
	raw, err := json.Marshal([]binding.Binding{*b})
	require.NoError(t, err)
	roster, err := binding.NewRoster(netID, []binding.Binding{*b})
	require.NoError(t, err)
	d := roster.Digest()
	goodPin := "--" + StakingGrandfatherDigestKey + "=" + hex.EncodeToString(d[:])
	wrongPin := "--" + StakingGrandfatherDigestKey + "=" + strings.Repeat("00", 32)
	secret := fixed(&staking.KMSStakingKeys{PQBindings: string(raw)})

	run := func(t *testing.T, kms kmsKeys, strict bool, flags ...string) (*binding.Roster, error) {
		v, err := BuildViper(BuildFlagSet(), flags)
		require.NoError(t, err)
		return load(v, netID, kms, staker.Leaf, pub, strict)
	}

	t.Run("classical-compat, bindings, no pin: boots, bindings inert", func(t *testing.T) {
		r, err := run(t, secret, false)
		require.NoError(t, err)
		require.Nil(t, r, "an inert roster must bind nothing")
		_, ok := r.Bound(pub)
		require.False(t, ok)
	})
	t.Run("classical-compat, bindings, pin: boots, pin ignored", func(t *testing.T) {
		r, err := run(t, secret, false, goodPin)
		require.NoError(t, err)
		require.Nil(t, r)
	})
	t.Run("classical-compat, wrong pin: boots, pin ignored", func(t *testing.T) {
		r, err := run(t, secret, false, wrongPin)
		require.NoError(t, err)
		require.Nil(t, r)
	})
	t.Run("classical-compat, pin and no bindings: boots", func(t *testing.T) {
		r, err := run(t, nil, false, goodPin)
		require.NoError(t, err)
		require.Nil(t, r)
	})
	t.Run("classical-compat, malformed bindings: refused", func(t *testing.T) {
		_, err := run(t, fixed(&staking.KMSStakingKeys{PQBindings: "{nope"}), false)
		require.ErrorIs(t, err, errBindingsMalformed)
		// valid JSON, structurally not a binding: a key of the wrong size
		bad := *b
		bad.MLDSA = bad.MLDSA[:10]
		rawBad, err := json.Marshal([]binding.Binding{bad})
		require.NoError(t, err)
		_, err = run(t, fixed(&staking.KMSStakingKeys{PQBindings: string(rawBad)}), false)
		require.ErrorIs(t, err, binding.ErrBadKey)
	})
	t.Run("strict, bindings, no pin: refused", func(t *testing.T) {
		_, err := run(t, secret, true)
		require.ErrorIs(t, err, errBindingsUnpinned)
	})
	t.Run("strict, right pin: boots, roster enforced", func(t *testing.T) {
		r, err := run(t, secret, true, goodPin)
		require.NoError(t, err)
		require.Equal(t, 1, r.Len())
		got, ok := r.Bound(pub)
		require.True(t, ok)
		require.Equal(t, b.NodeID, got)
	})
	t.Run("strict, wrong pin: refused", func(t *testing.T) {
		_, err := run(t, secret, true, wrongPin)
		require.ErrorIs(t, err, errPinMismatch)
	})
	t.Run("strict, pin and no bindings: refused", func(t *testing.T) {
		_, err := run(t, nil, true, goodPin)
		require.ErrorIs(t, err, errPinNoBindings)
	})
}

// The profile the config layer reads is the network's own. Mainnet is strict,
// testnet pins no profile; a local network is whatever its genesis says.
func TestNetworkProfile(t *testing.T) {
	strict, err := (&node.Config{NetworkID: 1}).RequiresPQHandshake()
	require.NoError(t, err)
	require.True(t, strict, "mainnet runs strict")

	strict, err = (&node.Config{NetworkID: 2}).RequiresPQHandshake()
	require.NoError(t, err)
	require.False(t, strict, "testnet pins no profile: classical-compat")
}

// nodeConfig is GetNodeConfig as luxd calls it, for a shipped network, with
// the staking keys and bindings the operator supplies.
func nodeConfig(t *testing.T, networkID uint32, flags ...string) (node.Config, error) {
	t.Helper()
	return nodeConfigIn(t, t.TempDir(), networkID, flags...)
}

// nodeConfigIn is nodeConfig in a data directory that keeps its keys between calls.
func nodeConfigIn(t *testing.T, dir string, networkID uint32, flags ...string) (node.Config, error) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, "staker.key")); err != nil {
		require.NoError(t, staking.InitNodeStakingKeyPair(filepath.Join(dir, "staker.key"), filepath.Join(dir, "staker.crt")))
		require.NoError(t, staking.InitNodePQKeyPair(filepath.Join(dir, "mldsa.key"), filepath.Join(dir, "mldsa.pub")))
	}
	v, err := BuildViper(BuildFlagSet(), append([]string{
		"--network-id=" + strconv.Itoa(int(networkID)),
		"--data-dir=" + dir,
		"--staking-tls-cert-file=" + filepath.Join(dir, "staker.crt"),
		"--staking-tls-key-file=" + filepath.Join(dir, "staker.key"),
		"--" + StakingEphemeralSignerEnabledKey + "=true",
		"--staking-mldsa-key-file=" + filepath.Join(dir, "mldsa.key"),
		"--staking-mldsa-pub-key-file=" + filepath.Join(dir, "mldsa.pub"),
	}, flags...))
	require.NoError(t, err)
	return GetNodeConfig(v)
}

// The network's own profile governs the identity luxd runs under. Testnet pins
// none: a node holding an ML-DSA key (every node auto-generates one) and a
// bindings field runs as its certificate, with no roster and no ML-DSA signer
// anywhere downstream.
func TestGetNodeConfig_ClassicalCompatIsOneIdentity(t *testing.T) {
	// Bindings need the node's own certificate for a roster that is merely
	// inert, so any well-formed roster for network 2 will do.
	other, err := staking.NewTLSCert()
	require.NoError(t, err)
	k, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	b, err := binding.Sign(2, [32]byte{}, other.PrivateKey.(crypto.Signer), other.Leaf.Raw, k.PublicKey.Bytes(), 1000)
	require.NoError(t, err)
	raw, err := json.Marshal([]binding.Binding{*b})
	require.NoError(t, err)
	content := "--" + StakingGrandfatherContentKey + "=" + base64.StdEncoding.EncodeToString(raw)
	r, err := binding.NewRoster(2, []binding.Binding{*b})
	require.NoError(t, err)
	d := r.Digest()
	pin := "--" + StakingGrandfatherDigestKey + "=" + hex.EncodeToString(d[:])

	cfg, err := nodeConfig(t, 2, content, pin)
	require.NoError(t, err)
	sc := cfg.StakingConfig
	require.True(t, sc.Grandfather == nil, "bindings and their digest pin are inert on testnet")
	require.True(t, sc.StakingMLDSA == nil, "no ML-DSA signer reaches the network or the chain manager")
	require.Empty(t, sc.StakingMLDSAPub)
	require.False(t, sc.IsStrictPQ())
	id, err := sc.DeriveNodeID(ids.Empty)
	require.NoError(t, err)
	require.Equal(t, ids.NodeIDFromCert(&ids.Certificate{Raw: sc.StakingTLSCert.Leaf.Raw, PublicKey: sc.StakingTLSCert.Leaf.PublicKey}), id)

	// What the chain manager does with this config: no ML-DSA signer, so the
	// proposervm builds a classical block, and its proposer is the NodeID the
	// node derived, the one the validator set holds.
	cert, err := staking.ParseCertificate(sc.StakingTLSCert.Leaf.Raw)
	require.NoError(t, err)
	blk, err := block.Build(ids.GenerateTestID(), time.Now(), 1, block.Epoch{}, cert, []byte("inner"), ids.GenerateTestID(), sc.StakingTLSCert.PrivateKey.(crypto.Signer))
	require.NoError(t, err)
	require.Equal(t, id, blk.Proposer())
}

// Mainnet ships a strict pin: the key stays. (That an operator genesis file
// cannot downgrade a shipped pin is TestSecurityProfilePin.)
func TestGetNodeConfig_ShippedStrictNetworkStaysStrict(t *testing.T) {
	cfg, err := nodeConfig(t, 1)
	require.NoError(t, err)
	require.NotNil(t, cfg.StakingConfig.StakingMLDSA)
	require.True(t, cfg.StakingConfig.IsStrictPQ())
}

// The pin of a shipped network is the shipped one. A network this binary ships
// nothing for takes its pin from the operator's genesis.
func TestSecurityProfilePin(t *testing.T) {
	shipped, err := builder.GetConfig(1)
	require.NoError(t, err)
	require.NotNil(t, shipped.SecurityProfile)

	weaker := *shipped.SecurityProfile
	weaker.ProfileID = 0
	require.Equal(t, shipped.SecurityProfile, (&node.Config{NetworkID: 1}).SecurityProfilePin())
	require.Equal(t, shipped.SecurityProfile, (&node.Config{NetworkID: 1, GenesisSecurityProfile: &weaker}).SecurityProfilePin(),
		"a genesis file never overrides a shipped pin")

	strict, err := (&node.Config{NetworkID: 4242, GenesisSecurityProfile: shipped.SecurityProfile}).RequiresPQHandshake()
	require.NoError(t, err)
	require.True(t, strict, "an unshipped network is what its genesis says")
	strict, err = (&node.Config{NetworkID: 4242}).RequiresPQHandshake()
	require.NoError(t, err)
	require.False(t, strict)
}

// Network 1 is strict. A staker's bindings, signed for the real genesis and
// pinned by digest, are enforced: the roster reaches the node, and the node
// whose key is bound speaks as its certificate. Bindings signed for another
// genesis are refused.
func TestGetNodeConfig_StrictEnforcesBindings(t *testing.T) {
	dir := t.TempDir()
	base, err := nodeConfigIn(t, dir, 1)
	require.NoError(t, err)
	sc := base.StakingConfig
	genesis := sha256.Sum256(base.GenesisBytes)
	signer := sc.StakingTLSCert.PrivateKey.(crypto.Signer)

	sign := func(g [32]byte) (content, pin string) {
		b, err := binding.Sign(1, g, signer, sc.StakingTLSCert.Leaf.Raw, sc.StakingMLDSAPub, 1000)
		require.NoError(t, err)
		raw, err := json.Marshal([]binding.Binding{*b})
		require.NoError(t, err)
		r, err := binding.NewRoster(1, []binding.Binding{*b})
		require.NoError(t, err)
		d := r.Digest()
		return "--" + StakingGrandfatherContentKey + "=" + base64.StdEncoding.EncodeToString(raw),
			"--" + StakingGrandfatherDigestKey + "=" + hex.EncodeToString(d[:])
	}

	content, pin := sign(genesis)
	cfg, err := nodeConfigIn(t, dir, 1, content, pin)
	require.NoError(t, err)
	require.NotNil(t, cfg.StakingConfig.Grandfather, "strict enforces the roster")
	require.Equal(t, 1, cfg.StakingConfig.Grandfather.Len())
	id, err := cfg.StakingConfig.DeriveNodeID(ids.Empty)
	require.NoError(t, err)
	require.Equal(t, ids.NodeIDFromCert(&ids.Certificate{Raw: sc.StakingTLSCert.Leaf.Raw, PublicKey: sc.StakingTLSCert.Leaf.PublicKey}), id)

	content, pin = sign([32]byte{1})
	_, err = nodeConfigIn(t, dir, 1, content, pin)
	require.ErrorIs(t, err, binding.ErrWrongGenesis)
}

// Network 3 (devnet) ships the strict pin since genesis v1.16.27: it keeps its
// ML-DSA key and is strict.
func TestGetNodeConfig_DevnetIsStrict(t *testing.T) {
	cfg, err := nodeConfig(t, 3)
	require.NoError(t, err)
	require.True(t, cfg.StakingConfig.StakingMLDSA != nil)
	require.True(t, cfg.StakingConfig.IsStrictPQ())
}

// A Permissive pin (any network whose genesis carries one) is classical.
func TestRequiresPQHandshake_Permissive(t *testing.T) {
	p := consensusconfig.Permissive()
	h, err := p.ComputeHash()
	require.NoError(t, err)
	pin := &genesiscfg.SecurityProfile{ProfileID: uint8(consensusconfig.ProfilePermissive), ProfileHashHex: hex.EncodeToString(h[:])}
	strict, err := (&node.Config{NetworkID: 4242, GenesisSecurityProfile: pin}).RequiresPQHandshake()
	require.NoError(t, err)
	require.False(t, strict)
}

// Devnet is strict by its shipped pin, under its network id and its chain-id
// alias alike; an operator genesis that pins Permissive cannot downgrade it.
func TestSecurityProfilePin_DevnetCannotBeDowngraded(t *testing.T) {
	p := consensusconfig.Permissive()
	h, err := p.ComputeHash()
	require.NoError(t, err)
	permissive := &genesiscfg.SecurityProfile{ProfileID: uint8(consensusconfig.ProfilePermissive), ProfileHashHex: hex.EncodeToString(h[:])}
	for _, id := range []uint32{3, 96367} {
		shipped, err := builder.GetConfig(id)
		require.NoError(t, err)
		require.NotNil(t, shipped.SecurityProfile)
		require.Equal(t, uint8(consensusconfig.ProfileStrictPQ), shipped.SecurityProfile.ProfileID)

		c := &node.Config{NetworkID: id, GenesisSecurityProfile: permissive}
		require.Equal(t, shipped.SecurityProfile, c.SecurityProfilePin())
		strict, err := c.RequiresPQHandshake()
		require.NoError(t, err)
		require.True(t, strict)
	}
}
