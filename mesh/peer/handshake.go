// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package peer

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/mesh/kem"
	"github.com/luxfi/node/staking/binding"
)

// PQHandshake is the application-layer post-quantum handshake performed
// after a TLS 1.3 (X25519+ML-KEM-768) channel is established. The TLS
// layer authenticates the underlying transport; this handshake binds the
// node-level ML-DSA-65 identity to an ML-KEM session, deriving an AEAD
// session key under cSHAKE256 customisation "NODE_AEAD_V1".
//
// Wire protocol (4 byte tags described below are encoded big-endian
// length-prefixed):
//
//	INIT (initiator → responder)
//	  ProtocolVersion u8                         ; 0x02 today
//	  ProfileID       u8                         ; LuxStrictPQ etc.
//	  ChainID         [32]byte                   ; primary-network or per-chain
//	  KEMScheme       u8                         ; ML-KEM-768 / ML-KEM-1024
//	  NodeID          [20]byte                   ; canonical Lux NodeID
//	  MLDSAPublicKey  [PublicKeySize]byte        ; FIPS 204 ML-DSA-65 pub
//	  KEMPublicKey    [PublicKeySize]byte        ; FIPS 203 ML-KEM-{768|1024}
//	  Sig             [SignatureSize]byte        ; ML-DSA-65 over running transcript
//
//	RESP (responder → initiator)
//	  ProtocolVersion u8                         ; echoed
//	  ProfileID       u8                         ; echoed
//	  ChainID         [32]byte                   ; echoed
//	  KEMScheme       u8                         ; echoed (responder MUST not downgrade)
//	  NodeID          [20]byte                   ; responder's NodeID
//	  MLDSAPublicKey  [PublicKeySize]byte        ; responder's identity
//	  KEMCiphertext   [CiphertextSize]byte       ; encapsulated against init KEM pub
//	  Sig             [SignatureSize]byte        ; ML-DSA-65 over running transcript
//
// Both sides then:
//
//  1. Derive shared_secret = ML-KEM.Decapsulate(KEMCiphertext)
//  2. Derive bound transcript = TupleHash256("NODE_TRANSCRIPT_V1",
//                                            INIT bytes ‖ RESP bytes ‖
//                                            init_ml_dsa_pub ‖ resp_ml_dsa_pub ‖
//                                            profile_id ‖ chain_id)
//  3. Derive aead_key = cSHAKE256("NODE_AEAD_V1",
//                                 scheme ‖ shared_secret ‖ transcript)
//
//	FINISH (initiator → responder)
//	  Sig             [SignatureSize]byte        ; ML-DSA-65 over INIT ‖ RESP ‖ channel
//
// Every signature also covers Channel: the RFC 5705 exporter of the TLS 1.3
// session the handshake runs inside. The initiator proves possession of its key
// over a transcript that holds the RESP the responder just made, so an INIT
// captured from another session proves nothing; and a handshake relayed between
// two TLS sessions does not verify, because their exporters differ. The
// responder accepts the initiator's identity only after FINISH verifies.
//
// The aead_key is what callers feed to ChaCha20-Poly1305 or AES-256-GCM
// for every subsequent frame on the connection.
//
// Strict-PQ enforcement: a peer with ForbidClassicalKEM=true refuses any
// INIT whose KEMScheme matches IsForbiddenInPQMode(). The check happens
// before any signature work runs, so a malicious peer cannot waste the
// verifier's CPU on a bogus signature.

const (
	// ProtocolVersionV1 is the legacy 2-message (INIT -> RESP) LP-10602 PQ
	// handshake protocol version, admitted only when AllowLegacyV1 is set.
	ProtocolVersionV1 uint8 = 0x01

	// ProtocolVersionV2 is the canonical 3-message (INIT -> RESP -> FINISH)
	// channel-bound LP-10602 PQ handshake protocol version.
	ProtocolVersionV2 uint8 = 0x02

	pqProtocolVersionV1 uint8 = ProtocolVersionV1
	pqProtocolVersionV2 uint8 = ProtocolVersionV2

	// nodeIDSize is the canonical Lux NodeID width (20 bytes; SHA-256
	// truncation per ids.NodeID).
	nodeIDSize = 20

	// chainIDSize is the canonical Lux ChainID width (32 bytes; SHA-256
	// per ids.ID).
	chainIDSize = 32

	// IdentityPublicKeySize is the ML-DSA-65 public key byte width per
	// FIPS 204 (1952 bytes).
	IdentityPublicKeySize = mldsa65.PublicKeySize

	// IdentitySignatureSize is the ML-DSA-65 signature byte width per
	// FIPS 204 (3309 bytes).
	IdentitySignatureSize = mldsa65.SignatureSize
)

// ProfileID is the per-handshake commitment to the chain-wide security
// profile. It mirrors consensus/config.ProfileID, and the byte values below
// ARE the wire commitment: a peer resolves them through that enum, so the two
// must agree byte for byte or the handshake fails on the value alone.
type ProfileID uint8

const (
	// ProfileNone — no profile committed; rejected by every strict peer.
	ProfileNone ProfileID = 0x00
	// ProfileStrictPQ — canonical strict-PQ profile, NIST-aligned.
	ProfileStrictPQ ProfileID = 0x01
	// ProfilePermissive — testnet / devnet.
	ProfilePermissive ProfileID = 0x02
	// ProfileFIPS — FIPS-204 + FIPS-202 only.
	ProfileFIPS ProfileID = 0x03
)

// String returns the canonical lowercase profile name.
func (p ProfileID) String() string {
	switch p {
	case ProfileNone:
		return "none"
	case ProfileStrictPQ:
		return "strict-pq"
	case ProfilePermissive:
		return "permissive"
	case ProfileFIPS:
		return "fips"
	default:
		return fmt.Sprintf("profile(0x%02x)", uint8(p))
	}
}

// IsStrict reports whether this profile mandates ForbidClassicalKEM.
func (p ProfileID) IsStrict() bool {
	return p == ProfileStrictPQ || p == ProfileFIPS
}

// HandshakeRole is initiator or responder; used only to scope ML-DSA-65
// signature contexts so an initiator's signature cannot be replayed as a
// responder's and vice versa.
type HandshakeRole uint8

const (
	roleInitiator HandshakeRole = 0x01
	roleResponder HandshakeRole = 0x02
)

func (r HandshakeRole) String() string {
	switch r {
	case roleInitiator:
		return "initiator"
	case roleResponder:
		return "responder"
	default:
		return fmt.Sprintf("role(0x%02x)", uint8(r))
	}
}

// LocalIdentity carries this node's ML-DSA-65 keypair and NodeID. The
// keypair is the ONLY long-term secret the PQ handshake holds; the KEM
// keypair is regenerated per-session.
type LocalIdentity struct {
	NodeID ids.NodeID
	Public *mldsa65.PublicKey
	Secret *mldsa65.PrivateKey
}

// NewLocalIdentity generates a fresh ML-DSA-65 identity. Convenience for
// tests and one-shot tooling; production nodes load their identity from
// persistent storage via NewLocalIdentityFromStakingKey.
//
// WARNING: the keypair this returns is EPHEMERAL and unrelated to any
// staking identity, so the NodeID it advertises cannot be bound to the
// validator set by a remote peer. Never use this for a node that must be
// recognised as a validator — use NewLocalIdentityFromStakingKey.
func NewLocalIdentity(nodeID ids.NodeID) (*LocalIdentity, error) {
	pk, sk, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("peer: generate ML-DSA-65 identity: %w", err)
	}
	return &LocalIdentity{NodeID: nodeID, Public: pk, Secret: sk}, nil
}

// NewLocalIdentityFromStakingKey builds a peer handshake identity from the
// node's PERSISTENT strict-PQ staking ML-DSA-65 keypair, supplied in
// canonical FIPS 204 byte form (pubBytes == mldsa65.PublicKeySize,
// privBytes == mldsa65.PrivateKeySize — exactly what
// crypto/mldsa.{PublicKey,PrivateKey}.Bytes() emit).
//
// Unlike NewLocalIdentity the keypair is NOT ephemeral: its public half is
// the very key MyNodeID derives from (StakingConfig.DeriveNodeID). That is
// what lets a remote peer verify the handshake signature AND bind the
// presented NodeID back to the validator set
// (see (*peer).adoptVerifiedPQIdentity). This is the constructor
// production nodes must use.
func NewLocalIdentityFromStakingKey(nodeID ids.NodeID, pubBytes, privBytes []byte) (*LocalIdentity, error) {
	pub, err := unpackMLDSAPub(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("peer: unpack staking ML-DSA-65 public key: %w", err)
	}
	sk := new(mldsa65.PrivateKey)
	if err := sk.UnmarshalBinary(privBytes); err != nil {
		return nil, fmt.Errorf("peer: parse staking ML-DSA-65 private key (size=%d, want=%d): %w",
			len(privBytes), mldsa65.PrivateKeySize, err)
	}
	return &LocalIdentity{NodeID: nodeID, Public: pub, Secret: sk}, nil
}

// HandshakeConfig pins the policy bits the handshake enforces. One value
// per peer connection; the network-level config builds one shared
// HandshakeConfig and hands a pointer to every per-peer goroutine.
type HandshakeConfig struct {
	// Profile is the chain-wide security profile this peer runs under.
	// The remote MUST advertise the same byte or the handshake aborts.
	Profile ProfileID

	// ChainID is the 32-byte commitment to the chain this peer is on.
	// Pinned into the transcript and the AEAD-key derivation, so two
	// peers on different chains never derive the same key even with
	// identical KEM material.
	ChainID [chainIDSize]byte

	// KEMScheme is the KEM the initiator offers. Responder MUST echo it
	// back; downgrading on the wire is refused.
	KEMScheme kem.KeyExchangeID

	// ForbidClassicalKEM is true on strict-PQ profiles; when set, the
	// handshake refuses any peer whose KEMScheme byte is in the
	// IsForbiddenInPQMode() set. Also refuses any non-PQ scheme in
	// non-classical positions.
	ForbidClassicalKEM bool

	// Channel is the TLS exporter of the connection this handshake runs in,
	// bound into every signature. The caller sets it per connection; a handshake
	// with none binds to no channel, which only a test should do.
	Channel []byte

	// Roster resolves a presented ML-DSA key to the NodeID it speaks for when
	// that is not the key's own: a genesis staker grandfathered onto this
	// profile. Nil binds nothing.
	Roster *binding.Roster

	// AllowLegacyV1 enables explicit responder-side negotiation of LP-10602 v1
	// (0x01, 2-message INIT -> RESP without channel binding or FINISH) or
	// initiator-side v1 when ProtocolVersion is explicitly set to
	// ProtocolVersionV1. False by default (strict v2 only).
	AllowLegacyV1 bool

	// ProtocolVersion optionally selects the initiator protocol version
	// (0 defaults to ProtocolVersionV2). ProtocolVersionV1 requires
	// AllowLegacyV1=true.
	ProtocolVersion uint8
}

// Errors returned by the PQ handshake. Each names exactly one contract
// violation.
var (
	// ErrHandshakeBadVersion — protocol version byte not understood.
	ErrHandshakeBadVersion = errors.New("peer: PQ handshake protocol version not understood")

	// ErrHandshakeProfileMismatch — initiator profile != responder profile
	// or != local-config profile.
	ErrHandshakeProfileMismatch = errors.New("peer: PQ handshake profile mismatch")

	// ErrHandshakeChainMismatch — chain IDs disagree across the handshake.
	ErrHandshakeChainMismatch = errors.New("peer: PQ handshake chain ID mismatch")

	// ErrHandshakeBadIdentity — ML-DSA-65 identity key or signature
	// failed to parse / verify.
	ErrHandshakeBadIdentity = errors.New("peer: PQ handshake identity invalid")

	// ErrHandshakeClassicalKEM — peer offered an explicit classical KEM
	// marker (X25519, P-256, P-384); strict-PQ peers refuse.
	ErrHandshakeClassicalKEM = errors.New("peer: PQ handshake refused classical KEM")

	// ErrHandshakeKEMScheme — peer offered a KEM scheme not allowed by
	// local config (e.g. responder downgraded ML-KEM-1024 to ML-KEM-768).
	ErrHandshakeKEMScheme = errors.New("peer: PQ handshake KEM scheme not admissible")

	// ErrHandshakeNodeIDZero — peer presented the zero NodeID.
	ErrHandshakeNodeIDZero = errors.New("peer: PQ handshake peer NodeID is zero")
)

// HandshakeInit is the initiator's first message. Field order is the
// canonical wire order; the running transcript hashes every field in this
// order before the initiator signs the running prefix.
type HandshakeInit struct {
	ProtocolVersion uint8
	Profile         ProfileID
	ChainID         [chainIDSize]byte
	KEMScheme       kem.KeyExchangeID
	NodeID          ids.NodeID
	MLDSAPub        []byte // length IdentityPublicKeySize
	KEMPub          []byte // length depends on KEMScheme
	Sig             []byte // length IdentitySignatureSize; covers transcript prefix
}

// HandshakeResp is the responder's reply. Same field shape; KEMCiphertext
// replaces KEMPublicKey.
type HandshakeResp struct {
	ProtocolVersion uint8
	Profile         ProfileID
	ChainID         [chainIDSize]byte
	KEMScheme       kem.KeyExchangeID
	NodeID          ids.NodeID
	MLDSAPub        []byte // length IdentityPublicKeySize
	KEMCiphertext   []byte // length depends on KEMScheme
	Sig             []byte // length IdentitySignatureSize; covers transcript prefix
}

// HandshakeResult is what both sides return at the end of a successful
// handshake. KEMSession carries the raw shared secret + bound transcript
// hash; AEADKey is the 256-bit cSHAKE256-derived key for the connection's
// authenticated cipher.
type HandshakeResult struct {
	Local             *LocalIdentity
	PeerNodeID        ids.NodeID
	PeerMLDSA         *mldsa65.PublicKey
	KEMSession        *kem.KEMSession
	AEADKey           [kem.AEADKeySize]byte
	NegotiatedVersion uint8
}

// InitiateHandshake is the initiator's side of the PQ peer handshake.
// Produces the INIT message ready to send on the wire, plus the
// per-session KEM decapsulation key the caller must retain until
// FinishInitiatorHandshake runs.
//
// Caller workflow:
//
//	init, kemSec, err := InitiateHandshake(cfg, local)
//	// send init.Bytes() on the wire
//	// receive resp bytes from peer
//	resp, err := ParseHandshakeResp(respBytes, cfg.KEMScheme)
//	result, err := FinishInitiatorHandshake(cfg, local, init, resp, kemSec)
func InitiateHandshake(
	cfg *HandshakeConfig,
	local *LocalIdentity,
) (*HandshakeInit, []byte /* kemSec */, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, nil, err
	}

	kemPub, kemSec, err := kem.GenerateKEMKeypair(cfg.KEMScheme, rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("peer: PQ init keypair: %w", err)
	}

	ver := cfg.initiatorVersion()
	init := &HandshakeInit{
		ProtocolVersion: ver,
		Profile:         cfg.Profile,
		ChainID:         cfg.ChainID,
		KEMScheme:       cfg.KEMScheme,
		NodeID:          local.NodeID,
		MLDSAPub:        packMLDSAPub(local.Public),
		KEMPub:          kemPub,
	}

	transcriptPrefix, ctx := cfg.signInput(ver, init.transcriptPrefix(roleInitiator), roleInitiator)
	sig := make([]byte, IdentitySignatureSize)
	if err := mldsa65.SignTo(
		local.Secret,
		transcriptPrefix,
		ctx,
		false, // deterministic mode; randomized=true is also valid, but determinism keeps test vectors stable
		sig,
	); err != nil {
		return nil, nil, fmt.Errorf("peer: PQ init sign: %w", err)
	}
	init.Sig = sig

	return init, kemSec, nil
}

// RespondHandshake is the responder's side. Accepts the parsed INIT,
// validates every cross-axis invariant, encapsulates against the
// initiator's KEM public key, signs the running transcript prefix, and
// returns both the RESP message and the resulting HandshakeResult.
//
// The result's AEADKey is already derived; the caller switches its
// transport to authenticated mode the moment RESP is sent.
func RespondHandshake(
	cfg *HandshakeConfig,
	local *LocalIdentity,
	init *HandshakeInit,
) (*HandshakeResp, *HandshakeResult, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, nil, err
	}
	if err := validateRemoteInit(cfg, init); err != nil {
		return nil, nil, err
	}

	// Parse initiator's MLDSA pub.
	peerPub, err := unpackMLDSAPub(init.MLDSAPub)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: parse peer MLDSA pub: %v",
			ErrHandshakeBadIdentity, err)
	}

	// Verify initiator's signature over the transcript prefix.
	initInput, initCtx := cfg.signInput(init.ProtocolVersion, init.transcriptPrefix(roleInitiator), roleInitiator)
	if !mldsa65.Verify(
		peerPub,
		initInput,
		initCtx,
		init.Sig,
	) {
		return nil, nil, fmt.Errorf("%w: initiator signature failed", ErrHandshakeBadIdentity)
	}

	// Encapsulate against the initiator's KEM key. The commitment is not
	// made here: the session carries a secret, and the transcript that
	// binds it is built below, once both messages are known.
	kemSess, ct, err := kem.InitiateKEMSession(cfg.KEMScheme, init.KEMPub)
	if err != nil {
		return nil, nil, fmt.Errorf("peer: PQ encapsulate: %w", err)
	}

	resp := &HandshakeResp{
		ProtocolVersion: init.ProtocolVersion,
		Profile:         cfg.Profile,
		ChainID:         cfg.ChainID,
		KEMScheme:       cfg.KEMScheme,
		NodeID:          local.NodeID,
		MLDSAPub:        packMLDSAPub(local.Public),
		KEMCiphertext:   ct,
	}

	respPrefix, respCtx := cfg.signInput(init.ProtocolVersion, resp.transcriptPrefix(init, roleResponder), roleResponder)
	sig := make([]byte, IdentitySignatureSize)
	if err := mldsa65.SignTo(
		local.Secret,
		respPrefix,
		respCtx,
		false,
		sig,
	); err != nil {
		return nil, nil, fmt.Errorf("peer: PQ resp sign: %w", err)
	}
	resp.Sig = sig

	// Bind the final transcript (init+resp+both ML-DSA pubs+profile+chain)
	// for AEAD key derivation.
	fullTranscript := bindAEADTranscript(init, resp)
	finalSession := &kem.KEMSession{
		SchemeID:       kemSess.SchemeID,
		SharedSecret:   kemSess.SharedSecret,
		TranscriptHash: kem.HashTranscript(fullTranscript),
	}

	return resp, &HandshakeResult{
		Local:             local,
		PeerNodeID:        init.NodeID,
		PeerMLDSA:         peerPub,
		KEMSession:        finalSession,
		AEADKey:           finalSession.DeriveAEADKey(),
		NegotiatedVersion: init.ProtocolVersion,
	}, nil
}

// FinishInitiatorHandshake is the initiator's third-stage step: validate
// the responder's RESP, decapsulate to recover the shared secret, bind
// the full transcript, and derive the AEAD key. Returns the same
// HandshakeResult shape as RespondHandshake so a caller can treat the
// post-handshake API symmetrically.
func FinishInitiatorHandshake(
	cfg *HandshakeConfig,
	local *LocalIdentity,
	init *HandshakeInit,
	resp *HandshakeResp,
	kemSec []byte,
) (*HandshakeResult, error) {
	if err := validateRemoteResp(cfg, init, resp); err != nil {
		return nil, err
	}

	peerPub, err := unpackMLDSAPub(resp.MLDSAPub)
	if err != nil {
		return nil, fmt.Errorf("%w: parse responder MLDSA pub: %v",
			ErrHandshakeBadIdentity, err)
	}

	respInput, respCtx := cfg.signInput(resp.ProtocolVersion, resp.transcriptPrefix(init, roleResponder), roleResponder)
	if !mldsa65.Verify(
		peerPub,
		respInput,
		respCtx,
		resp.Sig,
	) {
		return nil, fmt.Errorf("%w: responder signature failed", ErrHandshakeBadIdentity)
	}

	kemSess, err := kem.RespondKEMSession(cfg.KEMScheme, kemSec, resp.KEMCiphertext)
	if err != nil {
		return nil, fmt.Errorf("peer: PQ decapsulate: %w", err)
	}

	fullTranscript := bindAEADTranscript(init, resp)
	finalSession := &kem.KEMSession{
		SchemeID:       kemSess.SchemeID,
		SharedSecret:   kemSess.SharedSecret,
		TranscriptHash: kem.HashTranscript(fullTranscript),
	}

	return &HandshakeResult{
		Local:             local,
		PeerNodeID:        resp.NodeID,
		PeerMLDSA:         peerPub,
		KEMSession:        finalSession,
		AEADKey:           finalSession.DeriveAEADKey(),
		NegotiatedVersion: resp.ProtocolVersion,
	}, nil
}

// initiatorVersion returns the protocol version byte an initiator sends.
func (c *HandshakeConfig) initiatorVersion() uint8 {
	if c.ProtocolVersion == pqProtocolVersionV1 && c.AllowLegacyV1 {
		return pqProtocolVersionV1
	}
	return pqProtocolVersionV2
}

// versionAllowed reports whether v is admitted by this config.
func (c *HandshakeConfig) versionAllowed(v uint8) bool {
	if v == pqProtocolVersionV2 {
		return true
	}
	return v == pqProtocolVersionV1 && c.AllowLegacyV1
}

// signInput returns the signed byte slice and FIPS 204 context for version v.
func (c *HandshakeConfig) signInput(v uint8, raw []byte, role HandshakeRole) ([]byte, []byte) {
	if v == pqProtocolVersionV1 {
		if role == roleInitiator {
			return raw, []byte("NODE_PQ_HANDSHAKE_V1/initiator")
		}
		return raw, []byte("NODE_PQ_HANDSHAKE_V1/responder")
	}
	if role == roleInitiator {
		return c.channelBound(raw), []byte("NODE_PQ_HANDSHAKE_V2/initiator")
	}
	return c.channelBound(raw), []byte("NODE_PQ_HANDSHAKE_V2/responder")
}

// channelBound is msg with the connection's TLS channel appended: what is
// actually signed. Length-prefixed, so no message can end where a channel begins.
func (c *HandshakeConfig) channelBound(msg []byte) []byte {
	out := make([]byte, 0, len(msg)+4+len(c.Channel))
	out = append(out, msg...)
	return appendLengthPrefixed(out, c.Channel)
}

// SignFinish is the initiator's last message: its signature over both
// messages and the channel. The RESP in it holds the responder's fresh
// ciphertext, so it can only have been made for this session.
func SignFinish(cfg *HandshakeConfig, local *LocalIdentity, init *HandshakeInit, resp *HandshakeResp) ([]byte, error) {
	sig := make([]byte, IdentitySignatureSize)
	if err := mldsa65.SignTo(local.Secret, cfg.channelBound(bindAEADTranscript(init, resp)),
		[]byte("NODE_PQ_HANDSHAKE_V2/finish"), false, sig); err != nil {
		return nil, fmt.Errorf("peer: PQ finish sign: %w", err)
	}
	return sig, nil
}

// VerifyFinish is the responder's check that the initiator holds the key it
// presented in INIT, for this session.
func VerifyFinish(cfg *HandshakeConfig, res *HandshakeResult, init *HandshakeInit, resp *HandshakeResp, sig []byte) error {
	if len(sig) != IdentitySignatureSize {
		return fmt.Errorf("%w: finish signature size=%d want=%d", ErrHandshakeBadIdentity, len(sig), IdentitySignatureSize)
	}
	if !mldsa65.Verify(res.PeerMLDSA, cfg.channelBound(bindAEADTranscript(init, resp)),
		[]byte("NODE_PQ_HANDSHAKE_V2/finish"), sig) {
		return fmt.Errorf("%w: initiator did not prove possession of its key for this session", ErrHandshakeBadIdentity)
	}
	return nil
}

// validateConfig refuses obviously bad configs at construction time. The
// rest of the handshake assumes cfg is sane.
func validateConfig(cfg *HandshakeConfig) error {
	if cfg == nil {
		return errors.New("peer: PQ handshake config is nil")
	}
	if cfg.KEMScheme.IsForbiddenInPQMode() {
		return fmt.Errorf("%w: local config offers %s",
			ErrHandshakeClassicalKEM, cfg.KEMScheme)
	}
	if !cfg.KEMScheme.IsPostQuantum() {
		return fmt.Errorf("%w: local config offers %s",
			ErrHandshakeKEMScheme, cfg.KEMScheme)
	}
	if cfg.Profile == ProfileNone {
		return fmt.Errorf("%w: local profile is None", ErrHandshakeProfileMismatch)
	}
	if cfg.ProtocolVersion != 0 && !cfg.versionAllowed(cfg.ProtocolVersion) {
		return fmt.Errorf("%w: local config requests version=0x%02x",
			ErrHandshakeBadVersion, cfg.ProtocolVersion)
	}
	return nil
}

// validateRemoteInit runs every cross-axis check on the parsed INIT
// before any expensive crypto runs.
func validateRemoteInit(cfg *HandshakeConfig, init *HandshakeInit) error {
	if init == nil {
		return errors.New("peer: PQ handshake init is nil")
	}
	if !cfg.versionAllowed(init.ProtocolVersion) {
		return fmt.Errorf("%w: peer offered version=0x%02x, want=0x%02x",
			ErrHandshakeBadVersion, init.ProtocolVersion, pqProtocolVersionV2)
	}
	if init.Profile != cfg.Profile {
		return fmt.Errorf("%w: local=%s peer=%s",
			ErrHandshakeProfileMismatch, cfg.Profile, init.Profile)
	}
	if init.ChainID != cfg.ChainID {
		return fmt.Errorf("%w: local=%x peer=%x",
			ErrHandshakeChainMismatch, cfg.ChainID, init.ChainID)
	}
	if cfg.ForbidClassicalKEM && init.KEMScheme.IsForbiddenInPQMode() {
		return fmt.Errorf("%w: peer offered %s",
			ErrHandshakeClassicalKEM, init.KEMScheme)
	}
	if init.KEMScheme != cfg.KEMScheme {
		return fmt.Errorf("%w: local=%s peer=%s",
			ErrHandshakeKEMScheme, cfg.KEMScheme, init.KEMScheme)
	}
	if init.NodeID == ids.EmptyNodeID {
		return ErrHandshakeNodeIDZero
	}
	if len(init.MLDSAPub) != IdentityPublicKeySize {
		return fmt.Errorf("%w: peer MLDSAPub size=%d want=%d",
			ErrHandshakeBadIdentity, len(init.MLDSAPub), IdentityPublicKeySize)
	}
	wantKEMPub, err := kem.PublicKeySize(init.KEMScheme)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHandshakeKEMScheme, err)
	}
	if len(init.KEMPub) != wantKEMPub {
		return fmt.Errorf("%w: peer KEMPub size=%d want=%d (scheme=%s)",
			ErrHandshakeKEMScheme, len(init.KEMPub), wantKEMPub, init.KEMScheme)
	}
	if len(init.Sig) != IdentitySignatureSize {
		return fmt.Errorf("%w: peer Sig size=%d want=%d",
			ErrHandshakeBadIdentity, len(init.Sig), IdentitySignatureSize)
	}
	return nil
}

// validateRemoteResp runs the responder-message version of the same
// cross-axis checks. Includes the no-downgrade rule (resp.KEMScheme must
// echo init.KEMScheme exactly).
func validateRemoteResp(cfg *HandshakeConfig, init *HandshakeInit, resp *HandshakeResp) error {
	if resp == nil {
		return errors.New("peer: PQ handshake resp is nil")
	}
	if resp.ProtocolVersion != init.ProtocolVersion {
		return fmt.Errorf("%w: peer offered version=0x%02x, want=0x%02x",
			ErrHandshakeBadVersion, resp.ProtocolVersion, init.ProtocolVersion)
	}
	if resp.Profile != cfg.Profile {
		return fmt.Errorf("%w: local=%s peer=%s",
			ErrHandshakeProfileMismatch, cfg.Profile, resp.Profile)
	}
	if resp.ChainID != cfg.ChainID {
		return fmt.Errorf("%w: local=%x peer=%x",
			ErrHandshakeChainMismatch, cfg.ChainID, resp.ChainID)
	}
	if cfg.ForbidClassicalKEM && resp.KEMScheme.IsForbiddenInPQMode() {
		return fmt.Errorf("%w: peer offered %s",
			ErrHandshakeClassicalKEM, resp.KEMScheme)
	}
	if resp.KEMScheme != init.KEMScheme {
		return fmt.Errorf("%w: responder downgraded KEM init=%s resp=%s",
			ErrHandshakeKEMScheme, init.KEMScheme, resp.KEMScheme)
	}
	if resp.NodeID == ids.EmptyNodeID {
		return ErrHandshakeNodeIDZero
	}
	if len(resp.MLDSAPub) != IdentityPublicKeySize {
		return fmt.Errorf("%w: peer MLDSAPub size=%d want=%d",
			ErrHandshakeBadIdentity, len(resp.MLDSAPub), IdentityPublicKeySize)
	}
	wantCT, err := kem.CiphertextSize(resp.KEMScheme)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHandshakeKEMScheme, err)
	}
	if len(resp.KEMCiphertext) != wantCT {
		return fmt.Errorf("%w: peer KEMCiphertext size=%d want=%d (scheme=%s)",
			ErrHandshakeKEMScheme, len(resp.KEMCiphertext), wantCT, resp.KEMScheme)
	}
	if len(resp.Sig) != IdentitySignatureSize {
		return fmt.Errorf("%w: peer Sig size=%d want=%d",
			ErrHandshakeBadIdentity, len(resp.Sig), IdentitySignatureSize)
	}
	return nil
}

// transcriptPrefix returns the canonical byte string the initiator signs
// over: every field of the INIT in wire order, MINUS the signature
// itself. role is bound into the signature context (not the prefix), so
// callers that need the bound prefix can recompute it deterministically.
func (h *HandshakeInit) transcriptPrefix(_ HandshakeRole) []byte {
	buf := make([]byte, 0, 256+len(h.MLDSAPub)+len(h.KEMPub))
	buf = append(buf, h.ProtocolVersion)
	buf = append(buf, byte(h.Profile))
	buf = append(buf, h.ChainID[:]...)
	buf = append(buf, byte(h.KEMScheme))
	nid := h.NodeID
	buf = append(buf, nid[:]...)
	buf = appendLengthPrefixed(buf, h.MLDSAPub)
	buf = appendLengthPrefixed(buf, h.KEMPub)
	return buf
}

// canonicalBytes returns the full INIT in wire order including the
// signature. Used as the transcript seed by the responder for KEM and as
// part of the AEAD-binding transcript.
func (h *HandshakeInit) canonicalBytes() []byte {
	buf := h.transcriptPrefix(roleInitiator)
	buf = appendLengthPrefixed(buf, h.Sig)
	return buf
}

// transcriptPrefix for the responder includes the entire INIT bytes so
// the responder's signature commits to what it observed from the
// initiator. role is unused (bound in context); kept for symmetry.
func (h *HandshakeResp) transcriptPrefix(init *HandshakeInit, _ HandshakeRole) []byte {
	buf := make([]byte, 0, 512+len(h.MLDSAPub)+len(h.KEMCiphertext))
	buf = append(buf, init.canonicalBytes()...)
	buf = append(buf, h.ProtocolVersion)
	buf = append(buf, byte(h.Profile))
	buf = append(buf, h.ChainID[:]...)
	buf = append(buf, byte(h.KEMScheme))
	nid := h.NodeID
	buf = append(buf, nid[:]...)
	buf = appendLengthPrefixed(buf, h.MLDSAPub)
	buf = appendLengthPrefixed(buf, h.KEMCiphertext)
	return buf
}

// canonicalBytes returns the full RESP in wire order including the
// signature. Independent of INIT bytes because the wire delivers RESP
// alone; the transcript-binding APIs glue the two.
func (h *HandshakeResp) canonicalBytes() []byte {
	buf := make([]byte, 0, 256+len(h.MLDSAPub)+len(h.KEMCiphertext)+len(h.Sig))
	buf = append(buf, h.ProtocolVersion)
	buf = append(buf, byte(h.Profile))
	buf = append(buf, h.ChainID[:]...)
	buf = append(buf, byte(h.KEMScheme))
	nid := h.NodeID
	buf = append(buf, nid[:]...)
	buf = appendLengthPrefixed(buf, h.MLDSAPub)
	buf = appendLengthPrefixed(buf, h.KEMCiphertext)
	buf = appendLengthPrefixed(buf, h.Sig)
	return buf
}

// bindAEADTranscript returns the byte string that gets hashed into the
// final TranscriptHash for AEAD key derivation. Per HIP-0078 §"Session
// key derivation", this MUST include: profile_id, chain_id, both peers'
// ML-DSA public keys, both wire messages. Re-listing fields that already
// appear inside init/resp.canonicalBytes() is intentional defense in
// depth: a manifest mismatch on profile or chain shows up here even if
// the encoding of init or resp drifted.
func bindAEADTranscript(init *HandshakeInit, resp *HandshakeResp) []byte {
	buf := make([]byte, 0, 1024)
	buf = append(buf, init.canonicalBytes()...)
	buf = append(buf, resp.canonicalBytes()...)
	buf = append(buf, byte(init.Profile))
	buf = append(buf, init.ChainID[:]...)
	buf = append(buf, init.MLDSAPub...)
	buf = append(buf, resp.MLDSAPub...)
	return buf
}

// packMLDSAPub packs an ML-DSA-65 public key into its canonical byte form.
func packMLDSAPub(pk *mldsa65.PublicKey) []byte {
	var buf [mldsa65.PublicKeySize]byte
	pk.Pack(&buf)
	out := make([]byte, mldsa65.PublicKeySize)
	copy(out, buf[:])
	return out
}

// unpackMLDSAPub parses an ML-DSA-65 public key from canonical bytes.
func unpackMLDSAPub(b []byte) (*mldsa65.PublicKey, error) {
	if len(b) != mldsa65.PublicKeySize {
		return nil, fmt.Errorf("public key size=%d want=%d", len(b), mldsa65.PublicKeySize)
	}
	var buf [mldsa65.PublicKeySize]byte
	copy(buf[:], b)
	pk := new(mldsa65.PublicKey)
	pk.Unpack(&buf)
	return pk, nil
}

// appendLengthPrefixed appends a 4-byte big-endian length and then b.
// Used inside transcript byte strings so two distinct concatenations
// cannot collide via a boundary ambiguity.
func appendLengthPrefixed(dst, b []byte) []byte {
	var lp [4]byte
	binary.BigEndian.PutUint32(lp[:], uint32(len(b)))
	dst = append(dst, lp[:]...)
	dst = append(dst, b...)
	return dst
}
