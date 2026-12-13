// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package peer

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/node/mesh/kem"
)

func finishFixture(t *testing.T, channel []byte) (*HandshakeConfig, *LocalIdentity, *HandshakeInit, *HandshakeResp, *HandshakeResult, *LocalIdentity) {
	t.Helper()
	initiator, responder, chainID := newTestIdentities(t)
	cfg := *pqTestConfig(chainID, kem.KeyExchangeMLKEM768)
	cfg.Channel = channel
	init, _, err := InitiateHandshake(&cfg, initiator)
	require.NoError(t, err)
	resp, res, err := RespondHandshake(&cfg, responder, init)
	require.NoError(t, err)
	return &cfg, initiator, init, resp, res, responder
}

func TestFinish_ProvesPossessionForThisSessionOnly(t *testing.T) {
	cfg, initiator, init, resp, res, _ := finishFixture(t, []byte("channel-A"))
	sig, err := SignFinish(cfg, initiator, init, resp)
	require.NoError(t, err)
	require.NoError(t, VerifyFinish(cfg, res, init, resp, sig))

	// The same FINISH on another TLS session does not verify.
	other := *cfg
	other.Channel = []byte("channel-B")
	require.ErrorIs(t, VerifyFinish(&other, res, init, resp, sig), ErrHandshakeBadIdentity)

	// A captured INIT replayed to a responder that makes a fresh RESP: the
	// replayer cannot sign FINISH, and an old FINISH does not cover the new RESP.
	_, _, init2, resp2, res2, _ := finishFixture(t, []byte("channel-A"))
	require.ErrorIs(t, VerifyFinish(cfg, res2, init2, resp2, sig), ErrHandshakeBadIdentity)
	require.ErrorIs(t, VerifyFinish(cfg, res, init, resp, nil), ErrHandshakeBadIdentity)
}

func TestInit_BoundToItsChannel(t *testing.T) {
	cfg, _, init, _, _, responder := finishFixture(t, []byte("channel-A"))
	other := *cfg
	other.Channel = []byte("channel-B")
	_, _, err := RespondHandshake(&other, responder, init)
	require.Error(t, err, "an INIT relayed from another TLS session verified")
}
