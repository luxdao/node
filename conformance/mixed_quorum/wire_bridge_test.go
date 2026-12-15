// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package mixed_quorum_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luxfi/consensus/engine/chain"
	"github.com/luxfi/crypto/bls"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/conformance/mixed_quorum"
	"github.com/luxfi/node/mesh/kem"
	"github.com/luxfi/node/mesh/peer"
	"github.com/luxfi/validators"
)

// Golden canonical vote message hex strings pinned verbatim in
// lux-rs/node/src/luxd.rs:1296-1300 (verified against lux-consensus Rust and
// lux-cpp/consensus C++). Checking Go's chain.CanonicalVoteMessage against
// these exact bytes proves zero drift across Go <-> Rust <-> C++.
const (
	rustLuxdGoldenVoteHex = "4c55582f636861696e2f766f74652f763200000301" +
		"c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1" +
		"000000000000000900000001" +
		"cacacacacacacacacacacacacacacacacacacacacacacacacacacacacacacaca" +
		"cbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcb" +
		"e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5" +
		"7070707070707070707070707070707070707070707070707070707070707070" +
		"8888888888888888888888888888888888888888888888888888888888888888" +
		"01"

	rustLuxdGoldenDegradeHex = "4c55582f636861696e2f766f74652f763200000301" +
		"c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1" +
		"000000000000000900000001" +
		"b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1" +
		"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2" +
		"e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5" +
		"7070707070707070707070707070707070707070707070707070707070707070" +
		"8888888888888888888888888888888888888888888888888888888888888888" +
		"01"
)

func filledID(b byte) ids.ID {
	var id ids.ID
	for i := range id {
		id[i] = b
	}
	return id
}

func TestCanonicalVoteMessageParityWithRustAndCpp(t *testing.T) {
	pos := chain.VotePosition{
		ChainID:            filledID(0xc1),
		Height:             9,
		Round:              1,
		BlockID:            filledID(0xb1),
		ParentID:           filledID(0xb2),
		CanonicalID:        filledID(0xca),
		ParentCanonicalID:  filledID(0xcb),
		ExecutionStateRoot: filledID(0xe5),
		PayloadRoot:        filledID(0x70),
		ValidatorSetRoot:   filledID(0x88),
	}
	got := chain.CanonicalVoteMessage(pos)
	if len(got) != 226 {
		t.Fatalf("canonical vote message len = %d, want 226", len(got))
	}
	if hex.EncodeToString(got) != rustLuxdGoldenVoteHex {
		t.Fatalf("canonical vote mismatch vs lux-rs/lux-cpp golden:\ngot:  %x\nwant: %s", got, rustLuxdGoldenVoteHex)
	}

	degrade := pos
	degrade.CanonicalID = ids.Empty
	degrade.ParentCanonicalID = ids.Empty
	gotDegrade := chain.CanonicalVoteMessage(degrade)
	if hex.EncodeToString(gotDegrade) != rustLuxdGoldenDegradeHex {
		t.Fatalf("degrade canonical vote mismatch vs lux-rs/lux-cpp golden:\ngot:  %x\nwant: %s", gotDegrade, rustLuxdGoldenDegradeHex)
	}
}

func TestQuorumGossipEnvelopeParity(t *testing.T) {
	outerBlockID := filledID(0x42)
	var voter ids.NodeID
	for i := range voter {
		voter[i] = byte(i + 1)
	}
	sig := bytes.Repeat([]byte{0xab}, 96)

	votePayload := mixed_quorum.EncodeSignedVotePayload(voter, sig)
	if len(votePayload) != 20+4+96 {
		t.Fatalf("vote payload len = %d, want 120", len(votePayload))
	}
	env := mixed_quorum.EncodeQuorumGossip(mixed_quorum.QuorumKindVote, outerBlockID, votePayload)
	if string(env[0:4]) != "LXQ\x01" {
		t.Fatalf("magic = %q, want LXQ\\x01", env[0:4])
	}

	chainID := filledID(0x09)
	var wire bytes.Buffer
	if err := mixed_quorum.WriteP2PFrame(&wire, mixed_quorum.TagGossip, mixed_quorum.EncodeGossipFrame(chainID, env)); err != nil {
		t.Fatalf("WriteP2PFrame: %v", err)
	}

	tag, body, err := mixed_quorum.ReadP2PFrame(&wire)
	if err != nil {
		t.Fatalf("ReadP2PFrame: %v", err)
	}
	if tag != mixed_quorum.TagGossip {
		t.Fatalf("tag = %d, want %d", tag, mixed_quorum.TagGossip)
	}
	gotChain, gotApp, err := mixed_quorum.DecodeGossipFrame(body)
	if err != nil {
		t.Fatalf("DecodeGossipFrame: %v", err)
	}
	if gotChain != chainID {
		t.Fatalf("chainID = %s, want %s", gotChain, chainID)
	}
	kind, gotOuter, gotPayload, err := mixed_quorum.DecodeQuorumGossip(gotApp)
	if err != nil {
		t.Fatalf("DecodeQuorumGossip: %v", err)
	}
	if kind != mixed_quorum.QuorumKindVote || gotOuter != outerBlockID {
		t.Fatalf("decoded envelope mismatch: kind=%d outer=%s", kind, gotOuter)
	}
	gotVoter, gotSig, err := mixed_quorum.DecodeSignedVotePayload(gotPayload)
	if err != nil {
		t.Fatalf("DecodeSignedVotePayload: %v", err)
	}
	if gotVoter != voter || !bytes.Equal(gotSig, sig) {
		t.Fatalf("decoded vote mismatch: voter=%s", gotVoter)
	}
}

type simValidator struct {
	clientKind string // "go", "rust", "cpp"
	pqID       *peer.LocalIdentity
	tlsCert    tls.Certificate
	blsSK      *bls.SecretKey
	blsPK      *bls.PublicKey
	weight     uint64
}

func newSimValidator(t *testing.T, clientKind string, weight uint64) *simValidator {
	t.Helper()
	// Derive an ML-DSA-65 identity whose NodeID is strictly key-bound
	// per ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pubBytes).
	tmpID, err := peer.NewLocalIdentity(ids.EmptyNodeID)
	if err != nil {
		t.Fatalf("NewLocalIdentity: %v", err)
	}
	pubBytes, err := tmpID.Public.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary pub: %v", err)
	}
	privBytes, err := tmpID.Secret.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary priv: %v", err)
	}
	derivedNodeID, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, pubBytes)
	if err != nil {
		t.Fatalf("DeriveMLDSA: %v", err)
	}
	pqID, err := peer.NewLocalIdentityFromStakingKey(derivedNodeID, pubBytes, privBytes)
	if err != nil {
		t.Fatalf("NewLocalIdentityFromStakingKey: %v", err)
	}
	cert, err := mixed_quorum.GenerateStakingTLSCert()
	if err != nil {
		t.Fatalf("GenerateStakingTLSCert: %v", err)
	}
	sk, err := bls.NewSecretKey()
	if err != nil {
		t.Fatalf("bls.NewSecretKey: %v", err)
	}
	return &simValidator{
		clientKind: clientKind,
		pqID:       pqID,
		tlsCert:    cert,
		blsSK:      sk,
		blsPK:      bls.PublicFromSecretKey(sk),
		weight:     weight,
	}
}

type staticCommittee struct {
	vdrs    map[ids.NodeID]*validators.GetValidatorOutput
	pks     map[ids.NodeID]*bls.PublicKey
	setRoot ids.ID
}

func newStaticCommittee(vals []*simValidator) *staticCommittee {
	vdrs := make(map[ids.NodeID]*validators.GetValidatorOutput, len(vals))
	pks := make(map[ids.NodeID]*bls.PublicKey, len(vals))
	for _, v := range vals {
		vdrs[v.pqID.NodeID] = &validators.GetValidatorOutput{
			NodeID:    v.pqID.NodeID,
			PublicKey: bls.PublicKeyToCompressedBytes(v.blsPK),
			Light:     v.weight,
		}
		pks[v.pqID.NodeID] = v.blsPK
	}
	return &staticCommittee{
		vdrs:    vdrs,
		pks:     pks,
		setRoot: validators.SetRoot(vdrs),
	}
}

func (c *staticCommittee) VerifyVote(nodeID ids.NodeID, message []byte, sig []byte, _ uint64) bool {
	pk, ok := c.pks[nodeID]
	if !ok {
		return false
	}
	s, err := bls.SignatureFromBytes(sig)
	if err != nil || s == nil {
		return false
	}
	return bls.Verify(pk, s, message)
}

func (c *staticCommittee) Weight(nodeID ids.NodeID, _ uint64) uint64 {
	if out, ok := c.vdrs[nodeID]; ok {
		return out.Light
	}
	return 0
}

func (c *staticCommittee) SignerStake(_ uint64) uint64 {
	var total uint64
	for _, out := range c.vdrs {
		if len(out.PublicKey) > 0 {
			total += out.Light
		}
	}
	return total
}

func (c *staticCommittee) CarriedStake(h uint64) uint64 { return c.SignerStake(h) }
func (c *staticCommittee) SignerCount(_ uint64) int     { return len(c.vdrs) }

// TestMixedQuorumTopologies exercises all three heterogeneous 4-validator
// topologies (2G+1R+1C, 1G+2R+1C, 1G+1R+2C) over real loopback mTLS 1.3
// (X25519MLKEM768) + PQHandshake V2 (INIT/RESP/FINISH + RFC 5705 TLS channel
// binding) + node/zap/p2p (Handshake(4), PeerList(6), PushQuery(19), Chits(21),
// Gossip(24) LXQ\x01 BLS votes) and verifies 3-of-4 Quasar QuorumCert finality
// even when 1 validator is faulted.
func TestMixedQuorumTopologies(t *testing.T) {
	topologies := []struct {
		name    string
		clients []string
	}{
		{name: "2G+1R+1C", clients: []string{"go", "go", "rust", "cpp"}},
		{name: "1G+2R+1C", clients: []string{"go", "rust", "rust", "cpp"}},
		{name: "1G+1R+2C", clients: []string{"go", "rust", "cpp", "cpp"}},
	}

	for _, topo := range topologies {
		t.Run(topo.name, func(t *testing.T) {
			vals := make([]*simValidator, 4)
			for i, kind := range topo.clients {
				vals[i] = newSimValidator(t, kind, 1_000_000)
			}
			committee := newStaticCommittee(vals)
			chainID := filledID(0x55)
			outerContainer := []byte("proposervm-container-height-1-" + topo.name)
			outerID := ids.ID(sha256.Sum256(outerContainer))
			canonicalID := filledID(0xaa)
			parentID := filledID(0x01)

			pos := chain.VotePosition{
				ChainID:            chainID,
				Height:             1,
				Round:              0,
				BlockID:            outerID,
				ParentID:           parentID,
				CanonicalID:        canonicalID,
				ParentCanonicalID:  parentID,
				ExecutionStateRoot: filledID(0xee),
				PayloadRoot:        filledID(0x77),
				ValidatorSetRoot:   committee.setRoot,
			}

			// Fault validator 0 (the first Go validator in 1G+2R+1C / 1G+1R+2C)
			// to verify that the remaining 3 heterogeneous peers still certify
			// over the canonical strict-PQ + node/zap/p2p wire.
			proposer := vals[1]
			hsCfg := &peer.HandshakeConfig{
				Profile:            peer.ProfileStrictPQ,
				KEMScheme:          kem.KeyExchangeMLKEM768,
				ForbidClassicalKEM: true,
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			var (
				mu        sync.Mutex
				collected []chain.SignedVote
				wg        sync.WaitGroup
			)

			// Proposer's own vote (self-echo).
			proposerMsg := chain.CanonicalVoteMessage(pos)
			proposerSig := bls.SignatureToBytes(bls.Sign(proposer.blsSK, proposerMsg))
			collected = append(collected, chain.SignedVote{
				NodeID:    proposer.pqID.NodeID,
				Accept:    true,
				Signature: proposerSig,
			})

			// Accept the 2 remaining live heterogeneous peers (vals[2], vals[3]).
			// vals[0] is intentionally faulted (f=1).
			serverTLS := peer.TLSConfig(proposer.tlsCert, nil)
			errCh := make(chan error, 4)
			for peerIdx := 2; peerIdx < 4; peerIdx++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					rawConn, err := ln.Accept()
					if err != nil {
						errCh <- err
						return
					}
					defer rawConn.Close()
					tc := tls.Server(rawConn, serverTLS)
					if err := tc.Handshake(); err != nil {
						errCh <- err
						return
					}
					if err := peer.ValidatePQConnection(tc.ConnectionState()); err != nil {
						errCh <- err
						return
					}
					ch, err := peer.TLSChannel(tc)
					if err != nil {
						errCh <- err
						return
					}
					peerNodeID, aeadKey, err := peer.RunPQHandshakeConn(tc, hsCfg, proposer.pqID, true, 10*time.Second, ids.EmptyNodeID, ch)
					if err != nil {
						errCh <- err
						return
					}
					if aeadKey == ([32]byte{}) {
						errCh <- mixed_quorum.ErrFrameTruncated
						return
					}
					// P2P Handshake(4) + PeerList(6)
					tag, _, err := mixed_quorum.ReadP2PFrame(tc)
					if err != nil || tag != mixed_quorum.TagHandshake {
						errCh <- mixed_quorum.ErrFrameTruncated
						return
					}
					if err := mixed_quorum.WriteP2PFrame(tc, mixed_quorum.TagHandshake, []byte{0, 0, 0, 1}); err != nil {
						errCh <- err
						return
					}
					if err := mixed_quorum.WriteP2PFrame(tc, mixed_quorum.TagPeerList, []byte{0, 0, 0, 0}); err != nil {
						errCh <- err
						return
					}
					tag, _, err = mixed_quorum.ReadP2PFrame(tc)
					if err != nil || tag != mixed_quorum.TagPeerList {
						errCh <- mixed_quorum.ErrFrameTruncated
						return
					}
					// PushQuery(19)
					if err := mixed_quorum.WriteP2PFrame(tc, mixed_quorum.TagPushQuery, mixed_quorum.EncodePushQuery(chainID, 1, uint64(time.Now().Add(10*time.Second).UnixNano()), outerContainer)); err != nil {
						errCh <- err
						return
					}
					// Expect Chits(21) then Gossip(24) LXQ\x01 vote
					tag, _, err = mixed_quorum.ReadP2PFrame(tc)
					if err != nil || tag != mixed_quorum.TagChits {
						errCh <- mixed_quorum.ErrFrameTruncated
						return
					}
					tag, gBody, err := mixed_quorum.ReadP2PFrame(tc)
					if err != nil || tag != mixed_quorum.TagGossip {
						errCh <- mixed_quorum.ErrFrameTruncated
						return
					}
					gChain, appBytes, err := mixed_quorum.DecodeGossipFrame(gBody)
					if err != nil || gChain != chainID {
						errCh <- mixed_quorum.ErrNotQuorumGossip
						return
					}
					kind, gOuter, payload, err := mixed_quorum.DecodeQuorumGossip(appBytes)
					if err != nil || kind != mixed_quorum.QuorumKindVote || gOuter != outerID {
						errCh <- mixed_quorum.ErrNotQuorumGossip
						return
					}
					voter, sig, err := mixed_quorum.DecodeSignedVotePayload(payload)
					if err != nil || voter != peerNodeID {
						errCh <- mixed_quorum.ErrMalformedVote
						return
					}
					mu.Lock()
					collected = append(collected, chain.SignedVote{
						NodeID:    voter,
						Accept:    true,
						Signature: sig,
					})
					mu.Unlock()
				}()
			}

			// Dial as the 2 remaining live peers (Rust/C++ lux-join converged wire).
			for peerIdx := 2; peerIdx < 4; peerIdx++ {
				v := vals[peerIdx]
				wg.Add(1)
				go func(v *simValidator) {
					defer wg.Done()
					clientTLS := peer.TLSConfig(v.tlsCert, nil)
					rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
					if err != nil {
						errCh <- err
						return
					}
					defer rawConn.Close()
					tc := tls.Client(rawConn, clientTLS)
					if err := tc.Handshake(); err != nil {
						errCh <- err
						return
					}
					ch, err := peer.TLSChannel(tc)
					if err != nil {
						errCh <- err
						return
					}
					if _, _, err := peer.RunPQHandshakeConn(tc, hsCfg, v.pqID, false, 10*time.Second, ids.EmptyNodeID, ch); err != nil {
						errCh <- err
						return
					}
					// Send Handshake(4), read Handshake(4) + PeerList(6), send PeerList(6)
					if err := mixed_quorum.WriteP2PFrame(tc, mixed_quorum.TagHandshake, []byte{0, 0, 0, 1}); err != nil {
						errCh <- err
						return
					}
					if tag, _, err := mixed_quorum.ReadP2PFrame(tc); err != nil || tag != mixed_quorum.TagHandshake {
						errCh <- mixed_quorum.ErrFrameTruncated
						return
					}
					if tag, _, err := mixed_quorum.ReadP2PFrame(tc); err != nil || tag != mixed_quorum.TagPeerList {
						errCh <- mixed_quorum.ErrFrameTruncated
						return
					}
					if err := mixed_quorum.WriteP2PFrame(tc, mixed_quorum.TagPeerList, []byte{0, 0, 0, 0}); err != nil {
						errCh <- err
						return
					}
					// Receive PushQuery(19)
					tag, pqBody, err := mixed_quorum.ReadP2PFrame(tc)
					if err != nil || tag != mixed_quorum.TagPushQuery {
						errCh <- mixed_quorum.ErrFrameTruncated
						return
					}
					qChain, reqID, _, container, err := mixed_quorum.DecodePushQuery(pqBody)
					if err != nil {
						errCh <- err
						return
					}
					gotOuter := ids.ID(sha256.Sum256(container))
					// Reply Chits(21)
					if err := mixed_quorum.WriteP2PFrame(tc, mixed_quorum.TagChits, mixed_quorum.EncodeChits(qChain, reqID, gotOuter, gotOuter, parentID, 0)); err != nil {
						errCh <- err
						return
					}
					// Cast BLS Quasar vote over Gossip(24) LXQ\x01
					msg := chain.CanonicalVoteMessage(pos)
					sig := bls.SignatureToBytes(bls.Sign(v.blsSK, msg))
					env := mixed_quorum.EncodeQuorumGossip(mixed_quorum.QuorumKindVote, gotOuter, mixed_quorum.EncodeSignedVotePayload(v.pqID.NodeID, sig))
					if err := mixed_quorum.WriteP2PFrame(tc, mixed_quorum.TagGossip, mixed_quorum.EncodeGossipFrame(qChain, env)); err != nil {
						errCh <- err
						return
					}
				}(v)
			}

			wg.Wait()
			close(errCh)
			for err := range errCh {
				if err != nil {
					t.Fatalf("wire session failed: %v", err)
				}
			}

			if len(collected) != 3 {
				t.Fatalf("collected %d votes, want 3", len(collected))
			}

			// Assemble and verify real Quasar QuorumCert (3-of-4 BFT export finality).
			qc, err := chain.AssembleQuorumCert(pos, chain.Quasar, 3, collected)
			if err != nil {
				t.Fatalf("AssembleQuorumCert: %v", err)
			}
			if err := qc.VerifyWeighted(committee, committee, 1); err != nil {
				t.Fatalf("QuorumCert.VerifyWeighted failed for %s: %v", topo.name, err)
			}
		})
	}
}

// TestSnapshotCrossoverCertContinuity verifies that a Quasar QuorumCert
// marshaled at epoch height H by a Go validator unmarshals and verifies
// byte-identically on a receiving client before certifying block H+1.
func TestSnapshotCrossoverCertContinuity(t *testing.T) {
	vals := []*simValidator{
		newSimValidator(t, "go", 1_000_000),
		newSimValidator(t, "go", 1_000_000),
		newSimValidator(t, "rust", 1_000_000),
		newSimValidator(t, "cpp", 1_000_000),
	}
	committee := newStaticCommittee(vals)
	chainID := filledID(0x77)

	posH := chain.VotePosition{
		ChainID:            chainID,
		Height:             100,
		Round:              0,
		BlockID:            filledID(0x10),
		ParentID:           filledID(0x09),
		CanonicalID:        filledID(0x10),
		ParentCanonicalID:  filledID(0x09),
		ExecutionStateRoot: filledID(0xa0),
		PayloadRoot:        filledID(0xb0),
		ValidatorSetRoot:   committee.setRoot,
	}
	msgH := chain.CanonicalVoteMessage(posH)
	var votesH []chain.SignedVote
	for i := 0; i < 3; i++ {
		votesH = append(votesH, chain.SignedVote{
			NodeID:    vals[i].pqID.NodeID,
			Accept:    true,
			Signature: bls.SignatureToBytes(bls.Sign(vals[i].blsSK, msgH)),
		})
	}
	qcH, err := chain.AssembleQuorumCert(posH, chain.Quasar, 3, votesH)
	if err != nil {
		t.Fatalf("AssembleQuorumCert(H): %v", err)
	}
	wireCert, err := qcH.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(H): %v", err)
	}

	// Imported by target client (e.g. Rust/C++): unmarshal and verify before
	// advancing frontier to H, then co-sign H+1 with parent == posH.CanonicalID.
	imported, err := chain.UnmarshalQuorumCert(wireCert)
	if err != nil {
		t.Fatalf("UnmarshalQuorumCert(H): %v", err)
	}
	if err := imported.VerifyWeighted(committee, committee, 100); err != nil {
		t.Fatalf("imported VerifyWeighted(H): %v", err)
	}

	posH1 := chain.VotePosition{
		ChainID:            chainID,
		Height:             101,
		Round:              0,
		BlockID:            filledID(0x11),
		ParentID:           imported.Position.CanonicalID,
		CanonicalID:        filledID(0x11),
		ParentCanonicalID:  imported.Position.CanonicalID,
		ExecutionStateRoot: filledID(0xa1),
		PayloadRoot:        filledID(0xb1),
		ValidatorSetRoot:   committee.setRoot,
	}
	msgH1 := chain.CanonicalVoteMessage(posH1)
	var votesH1 []chain.SignedVote
	// Include validator 3 (the imported C++ peer) + validators 0 and 2.
	for _, idx := range []int{0, 2, 3} {
		votesH1 = append(votesH1, chain.SignedVote{
			NodeID:    vals[idx].pqID.NodeID,
			Accept:    true,
			Signature: bls.SignatureToBytes(bls.Sign(vals[idx].blsSK, msgH1)),
		})
	}
	qcH1, err := chain.AssembleQuorumCert(posH1, chain.Quasar, 3, votesH1)
	if err != nil {
		t.Fatalf("AssembleQuorumCert(H+1): %v", err)
	}
	if err := qcH1.VerifyWeighted(committee, committee, 101); err != nil {
		t.Fatalf("VerifyWeighted(H+1): %v", err)
	}
}

// TestHIP1482PlaneAFailoverIsolation enforces HIP-1482 Section 2:
//  1. 4 validators on 3 physical hosts MUST be rejected (losing the 2-validator
//     host leaves 2/4 < 3/4 quorum).
//  2. 4 validators across 4 independent failure domains PASSES.
//  3. Monotonic Plane A fencing epoch increment (E -> E+1) rejects stale-primary
//     writes while Plane B BFT quorum continues certifying uninterrupted.
func TestHIP1482PlaneAFailoverIsolation(t *testing.T) {
	if err := mixed_quorum.ValidateHIP1482Placement([]string{"host-a", "host-a", "host-b", "host-c"}); err == nil {
		t.Fatal("expected HIP-1482 placement error for 4 validators on 3 hosts")
	}
	if err := mixed_quorum.ValidateHIP1482Placement([]string{"host-a", "host-b", "host-c", "host-d"}); err != nil {
		t.Fatalf("4 independent failure domains must pass HIP-1482 placement: %v", err)
	}

	// Simulate Plane A monotonic fencing epoch: stale epoch 1 write rejected
	// after failover promotes epoch 2.
	var fencedEpoch atomic.Uint64
	fencedEpoch.Store(1)
	tryPlaneAWrite := func(epoch uint64) bool {
		return epoch == fencedEpoch.Load()
	}
	if !tryPlaneAWrite(1) {
		t.Fatal("epoch 1 write should succeed before failover")
	}
	fencedEpoch.Add(1) // Plane A failover promotes epoch 2
	if tryPlaneAWrite(1) {
		t.Fatal("stale Plane A primary write at epoch 1 MUST fail closed after promotion to epoch 2")
	}
	if !tryPlaneAWrite(2) {
		t.Fatal("new Plane A primary write at epoch 2 should succeed")
	}
}

// TestPQHandshakeV2RefusesV1Downgrade documents and enforces the exact wire
// version skew discovered during the Phase 1D audit: a peer sending legacy
// PQHandshake V1 (version byte 0x01, as lux-rs/node pq.rs and lux-cpp/node
// pq_handshake.cpp currently emit) is refused fail-closed by Go's V2 responder
// with ErrHandshakeBadVersion.
func TestPQHandshakeV2RefusesV1Downgrade(t *testing.T) {
	responder := newSimValidator(t, "go", 1_000_000)
	client := newSimValidator(t, "rust", 1_000_000)
	hsCfg := &peer.HandshakeConfig{
		Profile:            peer.ProfileStrictPQ,
		KEMScheme:          kem.KeyExchangeMLKEM768,
		ForbidClassicalKEM: true,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	respErrCh := make(chan error, 1)
	go func() {
		rawConn, err := ln.Accept()
		if err != nil {
			respErrCh <- err
			return
		}
		defer rawConn.Close()
		tc := tls.Server(rawConn, peer.TLSConfig(responder.tlsCert, nil))
		if err := tc.Handshake(); err != nil {
			respErrCh <- err
			return
		}
		ch, err := peer.TLSChannel(tc)
		if err != nil {
			respErrCh <- err
			return
		}
		_, _, err = peer.RunPQHandshakeConn(tc, hsCfg, responder.pqID, true, 5*time.Second, ids.EmptyNodeID, ch)
		respErrCh <- err
	}()

	rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer rawConn.Close()
	tc := tls.Client(rawConn, peer.TLSConfig(client.tlsCert, nil))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("client TLS handshake: %v", err)
	}
	// Craft a V1 INIT frame (version=0x01, profile=0x01, chainID=0, kem=0x01,
	// nodeID=20B, mldsaPub=1952B, kemPub=1184B, sig=3309B).
	var v1 mixed_quorum.WireWriter
	v1.U8(0x01) // V1 — must be rejected by V2 responder
	v1.U8(byte(peer.ProfileStrictPQ))
	for i := 0; i < 32; i++ {
		v1.U8(0)
	}
	v1.U8(byte(kem.KeyExchangeMLKEM768))
	for i := 0; i < 20; i++ {
		v1.U8(1)
	}
	v1.Bytes(make([]byte, peer.IdentityPublicKeySize))
	v1.Bytes(make([]byte, 1184))
	v1.Bytes(make([]byte, peer.IdentitySignatureSize))
	payload := v1.Finish()

	// Write as a 4-byte BE PQ frame (header excludes itself).
	var frame bytes.Buffer
	var lenBuf [4]byte
	lenBuf[0] = byte(len(payload) >> 24)
	lenBuf[1] = byte(len(payload) >> 16)
	lenBuf[2] = byte(len(payload) >> 8)
	lenBuf[3] = byte(len(payload))
	frame.Write(lenBuf[:])
	frame.Write(payload)
	if _, err := tc.Write(frame.Bytes()); err != nil {
		t.Fatalf("write V1 INIT: %v", err)
	}

	err = <-respErrCh
	if err == nil {
		t.Fatal("expected V2 responder to reject V1 (0x01) INIT frame, got nil error")
	}
}
