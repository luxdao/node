// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package config

import (
	"crypto"
	"crypto/x509"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-json-experiment/json"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/config/node"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
)

func fixed(k *staking.KMSStakingKeys) kmsKeys {
	return func() (*staking.KMSStakingKeys, error) { return k, nil }
}

// load is what the node does with bindings: parse them, then settle them under
// the profile. The roster is signed for the zero genesis.
func load(v *viper.Viper, netID uint32, kms kmsKeys, leaf *x509.Certificate, pub []byte, strict bool) (*binding.Roster, error) {
	r, err := parseGrandfather(v, netID, kms)
	if err != nil {
		return nil, err
	}
	return enforceGrandfather(v, r, strict, [32]byte{}, leaf, pub)
}

func TestLoadGrandfather(t *testing.T) {
	const netID = 1
	staker, err := staking.NewTLSCert()
	require.NoError(t, err)
	other, err := staking.NewTLSCert()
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
	pin := "--" + StakingGrandfatherDigestKey + "=" + hex.EncodeToString(d[:])
	flags := func(extra ...string) []string { return append(extra, pin) }

	t.Run("none", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), nil)
		require.NoError(t, err)
		r, err := load(v, netID, nil, staker.Leaf, pub, true)
		require.NoError(t, err)
		require.Nil(t, r)
	})
	t.Run("content flag", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), flags("--"+StakingGrandfatherContentKey+"="+base64.StdEncoding.EncodeToString(raw)))
		require.NoError(t, err)
		r, err := load(v, netID, nil, staker.Leaf, pub, true)
		require.NoError(t, err)
		id, ok := r.Bound(pub)
		require.True(t, ok)
		require.Equal(t, b.NodeID, id)
	})
	t.Run("file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bindings.json")
		require.NoError(t, os.WriteFile(path, raw, 0o600))
		v, err := BuildViper(BuildFlagSet(), flags("--"+StakingGrandfatherFileKey+"="+path))
		require.NoError(t, err)
		r, err := load(v, netID, nil, staker.Leaf, pub, true)
		require.NoError(t, err)
		require.Equal(t, 1, r.Len())
	})
	t.Run("kms field", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), flags())
		require.NoError(t, err)
		r, err := load(v, netID, fixed(&staking.KMSStakingKeys{PQBindings: string(raw)}), staker.Leaf, pub, true)
		require.NoError(t, err)
		require.Equal(t, 1, r.Len())
	})
	t.Run("a pin with no bindings is refused", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), flags())
		require.NoError(t, err)
		_, err = load(v, netID, nil, staker.Leaf, pub, true)
		require.ErrorIs(t, err, errPinNoBindings)
	})
	t.Run("bindings without a pin are refused", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), nil)
		require.NoError(t, err)
		_, err = load(v, netID, fixed(&staking.KMSStakingKeys{PQBindings: string(raw)}), staker.Leaf, pub, true)
		require.ErrorIs(t, err, errBindingsUnpinned)
	})
	t.Run("a different roster than the pin is refused", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), []string{"--" + StakingGrandfatherDigestKey + "=" + strings.Repeat("00", 32)})
		require.NoError(t, err)
		_, err = load(v, netID, fixed(&staking.KMSStakingKeys{PQBindings: string(raw)}), staker.Leaf, pub, true)
		require.ErrorIs(t, err, errPinMismatch)
	})
	t.Run("another network", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), flags())
		require.NoError(t, err)
		_, err = load(v, netID+1, fixed(&staking.KMSStakingKeys{PQBindings: string(raw)}), staker.Leaf, pub, true)
		require.ErrorIs(t, err, errBindingsMalformed)
	})
	t.Run("not json", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), flags())
		require.NoError(t, err)
		_, err = load(v, netID, fixed(&staking.KMSStakingKeys{PQBindings: "nope"}), staker.Leaf, pub, true)
		require.ErrorIs(t, err, errBindingsMalformed)
	})
	t.Run("a genesis other than the one signed for is refused", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), flags())
		require.NoError(t, err)
		r, err := parseGrandfather(v, netID, fixed(&staking.KMSStakingKeys{PQBindings: string(raw)}))
		require.NoError(t, err)
		_, err = enforceGrandfather(v, r, true, [32]byte{1}, staker.Leaf, pub)
		require.ErrorIs(t, err, binding.ErrWrongGenesis)
	})
	t.Run("this key bound to another staker's certificate", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), flags())
		require.NoError(t, err)
		_, err = load(v, netID, fixed(&staking.KMSStakingKeys{PQBindings: string(raw)}), other.Leaf, pub, true)
		require.ErrorIs(t, err, errOwnKeyBinding)
	})
	t.Run("someone else's key in the roster is fine", func(t *testing.T) {
		v, err := BuildViper(BuildFlagSet(), flags())
		require.NoError(t, err)
		mine, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
		require.NoError(t, err)
		r, err := load(v, netID, fixed(&staking.KMSStakingKeys{PQBindings: string(raw)}), other.Leaf, mine.PublicKey.Bytes(), true)
		require.NoError(t, err)
		require.Equal(t, 1, r.Len())
	})
}

// The node derives the staker's certificate NodeID when its ML-DSA key is
// bound, its ML-DSA NodeID otherwise, and a chain-scoped derivation never.
func TestDeriveNodeID_Grandfathered(t *testing.T) {
	staker, err := staking.NewTLSCert()
	require.NoError(t, err)
	key, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	pub := key.PublicKey.Bytes()
	b, err := binding.Sign(1, [32]byte{}, staker.PrivateKey.(crypto.Signer), staker.Leaf.Raw, pub, 1000)
	require.NoError(t, err)
	roster, err := binding.NewRoster(1, []binding.Binding{*b})
	require.NoError(t, err)

	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pub)
	require.NoError(t, err)

	c := node.StakingConfig{StakingTLSCert: *staker, StakingMLDSA: key, StakingMLDSAPub: pub, Grandfather: roster}
	got, err := c.DeriveNodeID(ids.Empty)
	require.NoError(t, err)
	require.Equal(t, b.NodeID, got)
	typed, err := c.DeriveTypedNodeID(ids.Empty)
	require.NoError(t, err)
	require.Equal(t, b.NodeID, typed.NodeID)

	scoped, err := c.DeriveNodeID(ids.GenerateTestID())
	require.NoError(t, err)
	require.NotEqual(t, b.NodeID, scoped)

	c.Grandfather = nil
	got, err = c.DeriveNodeID(ids.Empty)
	require.NoError(t, err)
	require.Equal(t, own, got)
}

// The ML-DSA keys come from the KMS secret as the PEM of the files, and a
// content flag or file overrides them.
func TestLoadStakingMLDSA_FromKMS(t *testing.T) {
	key, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	kms := &staking.KMSStakingKeys{
		MLDSASecretKey: string(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-65 PRIVATE KEY", Bytes: key.Bytes()})),
		MLDSAPublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-65 PUBLIC KEY", Bytes: key.PublicKey.Bytes()})),
	}
	v, err := BuildViper(BuildFlagSet(), nil)
	require.NoError(t, err)
	priv, pub, _, _, err := loadStakingMLDSA(v, fixed(kms))
	require.NoError(t, err)
	require.NotNil(t, priv)
	require.Equal(t, key.PublicKey.Bytes(), pub)

	// A secret that holds only half is a mistake, not a classical node.
	_, _, _, _, err = loadStakingMLDSA(v, fixed(&staking.KMSStakingKeys{MLDSAPublicKey: kms.MLDSAPublicKey}))
	require.Error(t, err)

	// A different key given explicitly wins over the KMS one.
	_, _, privPEM, pubPEM := writeMLDSAFixture(t, t.TempDir())
	v, err = BuildViper(BuildFlagSet(), []string{
		"--" + StakingMLDSAKeyContentKey + "=" + base64.StdEncoding.EncodeToString(privPEM),
		"--" + StakingMLDSAPubKeyContentKey + "=" + base64.StdEncoding.EncodeToString(pubPEM),
	})
	require.NoError(t, err)
	_, got, _, _, err := loadStakingMLDSA(v, fixed(kms))
	require.NoError(t, err)
	require.NotEqual(t, key.PublicKey.Bytes(), got)
}
