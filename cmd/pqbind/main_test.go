// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/go-json-experiment/json"
	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
)

func stakingSecret(t *testing.T) (string, ids.NodeID) {
	t.Helper()
	certPEM, keyPEM, err := staking.NewCertAndKeyBytes()
	require.NoError(t, err)
	c, err := staking.LoadTLSCertFromBytes(keyPEM, certPEM)
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]any{
		"tls_cert": string(certPEM), "tls_key": string(keyPEM), "signer_key": "abcd",
	})
	require.NoError(t, err)
	return string(raw), ids.NodeIDFromCert(&ids.Certificate{Raw: c.Leaf.Raw, PublicKey: c.Leaf.PublicKey})
}

func TestKeygenSignRoster(t *testing.T) {
	secret, id := stakingSecret(t)

	var withKey bytes.Buffer
	require.NoError(t, run([]string{"keygen"}, strings.NewReader(secret), &withKey))
	require.Contains(t, withKey.String(), "mldsa_secret_key")
	require.Contains(t, withKey.String(), "signer_key", "fields it does not own survive")

	// A second keygen would replace a validator's identity.
	require.ErrorContains(t, run([]string{"keygen"}, bytes.NewReader(withKey.Bytes()), &bytes.Buffer{}), "refusing to replace")

	var out bytes.Buffer
	require.NoError(t, run([]string{"sign", "-network", "1", "-genesis", strings.Repeat("ab", 32), "-sunset", "2027-12-31T00:00:00Z"}, bytes.NewReader(withKey.Bytes()), &out))
	require.NotContains(t, out.String(), "mldsa_secret_key")
	require.NotContains(t, out.String(), "tls_key")
	var b binding.Binding
	require.NoError(t, json.Unmarshal(out.Bytes(), &b))
	require.Equal(t, id, b.NodeID)
	require.NoError(t, b.Verify(1, [32]byte(bytes.Repeat([]byte{0xab}, 32))))
	require.Error(t, b.Verify(2, [32]byte(bytes.Repeat([]byte{0xab}, 32))))

	// No key, nothing to bind.
	require.ErrorContains(t, run([]string{"sign", "-network", "1", "-genesis", strings.Repeat("ab", 32), "-sunset", "2027-12-31T00:00:00Z"}, strings.NewReader(secret), &bytes.Buffer{}), "run keygen first")
	require.Error(t, run([]string{"sign", "-network", "1"}, strings.NewReader(secret), &bytes.Buffer{}))
}

// The hash a binding commits to is the shipped genesis's. A change to how the
// genesis is encoded would make every roster refuse its node; this stops it
// shipping unnoticed.
func TestGenesisHashIsStable(t *testing.T) {
	var out bytes.Buffer
	require.NoError(t, run([]string{"genesis", "-network", "1"}, strings.NewReader(""), &out))
	require.Equal(t, "3d93ba453a32e4ecf4b56e446d1997d65f0f706ff44aff2d32f5d1589849e1ae\n", out.String())
}
