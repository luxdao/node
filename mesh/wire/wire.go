// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package wire implements the canonical versioned ZAP/PQ Validator Wire Codec
// (wire_v2, LP-10602 & HIP-1484 aligned) shared byte-for-byte across Go, Rust,
// and C++ Lux validator nodes.
//
// All fixed-width integers are big-endian. Post-handshake ZAP frames carry a
// 5-byte header:
//
//	[4-byte BE payload_len][1-byte raw_msg_type][payload_len bytes]
//
// When FlagAEADSealed is negotiated in MsgGreeting (63), every subsequent frame
// payload is sealed with RFC 8439 ChaCha20-Poly1305 under directional keys
// derived via cSHAKE256("WireV2Key", "LUX_WIRE_V2_I2R" | "LUX_WIRE_V2_R2I")
// from the PQ handshake's 32-byte AEADKey and 32-byte ChainID, with a 12-byte
// big-endian sequence nonce ([0,0,0,0] || u64be(seq)) and 33-byte AAD
// ([raw_msg_type] || chain_id[32]).
package wire

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"
)

const (
	// WireVersionV1 is the legacy unversioned validator wire.
	WireVersionV1 uint16 = 1
	// WireVersionV2 is the canonical multi-client ZAP/PQ validator wire.
	WireVersionV2 uint16 = 2

	// ZAPHeaderSize is the 5-byte ZAP frame header (4-byte BE length + 1-byte type).
	ZAPHeaderSize = 5
	// ZAPResponseFlag marks response frames (bit 7).
	ZAPResponseFlag uint8 = 0x80
	// ZAPErrorFlag marks error response frames (bit 6).
	ZAPErrorFlag uint8 = 0x40
	// ZAPTypeMask selects the 6-bit base message type ID (0..63).
	ZAPTypeMask uint8 = 0x3F
	// ZAPMaxMessage is the protocol-wide ZAP ceiling (16 MiB).
	ZAPMaxMessage uint32 = 16 * 1024 * 1024

	// Canonical ZAP consensus message type IDs (lower 6 bits, zero collision
	// with luxfi/api/zap service bands).
	MsgAsk      uint8 = 57
	MsgAnswer   uint8 = MsgAsk | ZAPResponseFlag // 185 (0xB9)
	MsgTx       uint8 = 58
	MsgProposal uint8 = 59
	MsgVote     uint8 = 62
	MsgGreeting uint8 = 63

	// Frame and payload size bounds.
	BlockMax        uint32 = 2 * 1024 * 1024 // 2 MiB
	ProposalVersion uint8  = 1
	ProposalSigSize        = 3309 // FIPS 204 ML-DSA-65 signature
	ProposalHead           = 1 + 8 + 8 + ProposalSigSize
	LinkMax         uint32 = BlockMax + ProposalHead // 2,100,478 bytes
	AEADTagSize     uint32 = 16                      // Poly1305 authentication tag
	SealedLinkMax   uint32 = LinkMax + AEADTagSize   // 2,100,494 bytes
	TxMax           uint32 = 128 * 1024              // 128 KiB
	BatchMax        uint32 = 64
	AskLen                 = 12 // from(u64be) || count(u32be)
	AnswerHeadLen          = 20 // from(u64be) || tip(u64be) || count(u32be)
	VoteMessageLen         = 226
	NodeIDLen              = 20
	ChainIDLen             = 32
	BLSSigLen              = 96
	VotePayloadLen         = (4 + VoteMessageLen) + (4 + NodeIDLen) + (4 + BLSSigLen) // 354
	GreetingLen            = 4 + 2 + 4 + ChainIDLen + 4 + NodeIDLen                   // 66

	// Capability flags carried in MsgGreeting (u32be).
	FlagAEADSealed     uint32 = 1 << 0
	FlagSignedProposal uint32 = 1 << 1
	FlagLP0117Vote     uint32 = 1 << 2
	KnownFlagsMask     uint32 = FlagAEADSealed | FlagSignedProposal | FlagLP0117Vote

	// Directional AEAD key derivation SP 800-185 cSHAKE256 labels.
	keyDeriveFunc = "WireV2Key"
	keyCustomI2R  = "LUX_WIRE_V2_I2R"
	keyCustomR2I  = "LUX_WIRE_V2_R2I"
)

// GreetingMagic is the 4-byte wire_v2 greeting identifier ("LWV2").
var GreetingMagic = [4]byte{'L', 'W', 'V', '2'}

// VoteDomainPrefix is the mandatory 18-byte LP-0117 LUX/chain/vote/v2 prefix.
var VoteDomainPrefix = []byte("LUX/chain/vote/v2\x00")

var (
	ErrFrameTooLarge     = errors.New("wire: frame exceeds max size")
	ErrTruncated         = errors.New("wire: truncated payload")
	ErrTrailingBytes     = errors.New("wire: trailing bytes after canonical payload")
	ErrBadMagic          = errors.New("wire: invalid greeting magic")
	ErrUnsupportedVer    = errors.New("wire: unsupported wire version")
	ErrUnknownFlags      = errors.New("wire: unknown capability flags")
	ErrInvalidMaxFrame   = errors.New("wire: invalid max_frame bound")
	ErrZeroNodeID        = errors.New("wire: node ID is zero")
	ErrChainMismatch     = errors.New("wire: chain ID mismatch")
	ErrReflectedPeer     = errors.New("wire: peer presented local node ID")
	ErrAEADRequired      = errors.New("wire: peer does not support required AEAD sealing")
	ErrBadAsk            = errors.New("wire: invalid sync ask")
	ErrBadAnswer         = errors.New("wire: invalid sync answer")
	ErrBadTx             = errors.New("wire: invalid transaction payload")
	ErrBadProposal       = errors.New("wire: invalid signed proposal")
	ErrBadVote           = errors.New("wire: invalid LP-0117 vote payload")
	ErrNonceExhausted    = errors.New("wire: AEAD sequence counter exhausted")
	ErrDecryptFailed     = errors.New("wire: AEAD frame authentication failed")
	ErrCiphertextInvalid = errors.New("wire: AEAD ciphertext length invalid")
)

// StripFlags returns the base 6-bit ZAP message type ID.
func StripFlags(raw uint8) uint8 { return raw & ZAPTypeMask }

// IsResponse reports whether bit 7 (ZAPResponseFlag) is set.
func IsResponse(raw uint8) bool { return raw&ZAPResponseFlag != 0 }

// IsError reports whether bit 6 (ZAPErrorFlag) is set.
func IsError(raw uint8) bool { return raw&ZAPErrorFlag != 0 }

// EncodeFrame wraps msgType and payload in the canonical 5-byte ZAP header.
func EncodeFrame(msgType uint8, payload []byte) ([]byte, error) {
	if uint64(len(payload)) > uint64(ZAPMaxMessage) {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), ZAPMaxMessage)
	}
	out := make([]byte, ZAPHeaderSize+len(payload))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(payload)))
	out[4] = msgType
	copy(out[ZAPHeaderSize:], payload)
	return out, nil
}

// DecodeFrame parses a single ZAP frame from raw bytes, enforcing maxPayload
// and rejecting trailing bytes.
func DecodeFrame(raw []byte, maxPayload uint32) (uint8, []byte, error) {
	if len(raw) < ZAPHeaderSize {
		return 0, nil, ErrTruncated
	}
	if maxPayload > ZAPMaxMessage {
		maxPayload = ZAPMaxMessage
	}
	n := binary.BigEndian.Uint32(raw[0:4])
	if n > maxPayload {
		return 0, nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, n, maxPayload)
	}
	if len(raw) != ZAPHeaderSize+int(n) {
		if len(raw) < ZAPHeaderSize+int(n) {
			return 0, nil, ErrTruncated
		}
		return 0, nil, ErrTrailingBytes
	}
	payload := make([]byte, n)
	copy(payload, raw[ZAPHeaderSize:])
	return raw[4], payload, nil
}

// WriteFrame writes a single ZAP frame to w in one Write call.
func WriteFrame(w io.Writer, msgType uint8, payload []byte) error {
	frame, err := EncodeFrame(msgType, payload)
	if err != nil {
		return err
	}
	_, err = w.Write(frame)
	return err
}

// ReadFrame reads a single ZAP frame from r, enforcing maxPayload before
// allocating the payload buffer.
func ReadFrame(r io.Reader, maxPayload uint32) (uint8, []byte, error) {
	if maxPayload > ZAPMaxMessage {
		maxPayload = ZAPMaxMessage
	}
	var hdr [ZAPHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[0:4])
	if n > maxPayload {
		return 0, nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, n, maxPayload)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[4], payload, nil
}

// Greeting is the 66-byte MsgGreeting (63) payload exchanged immediately after
// the PQ handshake to negotiate wire_v2 capabilities and verify ChainID parity.
type Greeting struct {
	WireVersion uint16
	Flags       uint32
	ChainID     [ChainIDLen]byte
	MaxFrame    uint32
	NodeID      [NodeIDLen]byte
}

// Negotiated describes the agreed link parameters after Greeting negotiation.
type Negotiated struct {
	WireVersion uint16
	Flags       uint32
	ChainID     [ChainIDLen]byte
	MaxFrame    uint32
	PeerNodeID  [NodeIDLen]byte
}

// AEADEnabled reports whether post-greeting ZAP frames are AEAD sealed.
func (n Negotiated) AEADEnabled() bool { return n.Flags&FlagAEADSealed != 0 }

func isZeroNodeID(id [NodeIDLen]byte) bool {
	var zero [NodeIDLen]byte
	return id == zero
}

// Encode serializes Greeting into its exact 66-byte big-endian representation.
func (g Greeting) Encode() ([]byte, error) {
	if g.WireVersion < WireVersionV2 {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedVer, g.WireVersion)
	}
	if g.Flags&^KnownFlagsMask != 0 {
		return nil, fmt.Errorf("%w: 0x%08x", ErrUnknownFlags, g.Flags)
	}
	if g.MaxFrame < VotePayloadLen || g.MaxFrame > LinkMax {
		return nil, fmt.Errorf("%w: %d", ErrInvalidMaxFrame, g.MaxFrame)
	}
	if isZeroNodeID(g.NodeID) {
		return nil, ErrZeroNodeID
	}
	out := make([]byte, GreetingLen)
	copy(out[0:4], GreetingMagic[:])
	binary.BigEndian.PutUint16(out[4:6], g.WireVersion)
	binary.BigEndian.PutUint32(out[6:10], g.Flags)
	copy(out[10:42], g.ChainID[:])
	binary.BigEndian.PutUint32(out[42:46], g.MaxFrame)
	copy(out[46:66], g.NodeID[:])
	return out, nil
}

// DecodeGreeting parses and validates a 66-byte MsgGreeting payload.
func DecodeGreeting(b []byte) (Greeting, error) {
	var g Greeting
	if len(b) != GreetingLen {
		if len(b) < GreetingLen {
			return g, ErrTruncated
		}
		return g, ErrTrailingBytes
	}
	if [4]byte(b[0:4]) != GreetingMagic {
		return g, ErrBadMagic
	}
	g.WireVersion = binary.BigEndian.Uint16(b[4:6])
	if g.WireVersion < WireVersionV2 {
		return g, fmt.Errorf("%w: %d", ErrUnsupportedVer, g.WireVersion)
	}
	g.Flags = binary.BigEndian.Uint32(b[6:10])
	if g.Flags&^KnownFlagsMask != 0 {
		return g, fmt.Errorf("%w: 0x%08x", ErrUnknownFlags, g.Flags)
	}
	copy(g.ChainID[:], b[10:42])
	g.MaxFrame = binary.BigEndian.Uint32(b[42:46])
	if g.MaxFrame < VotePayloadLen || g.MaxFrame > LinkMax {
		return g, fmt.Errorf("%w: %d", ErrInvalidMaxFrame, g.MaxFrame)
	}
	copy(g.NodeID[:], b[46:66])
	if isZeroNodeID(g.NodeID) {
		return g, ErrZeroNodeID
	}
	return g, nil
}

// Negotiate validates compatibility between local and remote Greeting messages
// and returns the mutually agreed wire_v2 link parameters.
func Negotiate(local, remote Greeting, requireAEAD bool) (Negotiated, error) {
	var neg Negotiated
	if local.ChainID != remote.ChainID {
		return neg, ErrChainMismatch
	}
	if isZeroNodeID(remote.NodeID) {
		return neg, ErrZeroNodeID
	}
	if local.NodeID == remote.NodeID {
		return neg, ErrReflectedPeer
	}
	ver := local.WireVersion
	if remote.WireVersion < ver {
		ver = remote.WireVersion
	}
	if ver < WireVersionV2 {
		return neg, fmt.Errorf("%w: negotiated %d", ErrUnsupportedVer, ver)
	}
	flags := local.Flags & remote.Flags
	if requireAEAD && (flags&FlagAEADSealed == 0) {
		return neg, ErrAEADRequired
	}
	maxFrame := local.MaxFrame
	if remote.MaxFrame < maxFrame {
		maxFrame = remote.MaxFrame
	}
	if maxFrame < VotePayloadLen || maxFrame > LinkMax {
		return neg, fmt.Errorf("%w: %d", ErrInvalidMaxFrame, maxFrame)
	}
	neg = Negotiated{
		WireVersion: ver,
		Flags:       flags,
		ChainID:     local.ChainID,
		MaxFrame:    maxFrame,
		PeerNodeID:  remote.NodeID,
	}
	return neg, nil
}

// Ask is the 12-byte big-endian MsgAsk (57) payload.
type Ask struct {
	From  uint64
	Count uint32
}

// Encode serializes Ask into 12 big-endian bytes.
func (a Ask) Encode() ([]byte, error) {
	if a.From == math.MaxUint64 || a.Count == 0 || a.Count > BatchMax {
		return nil, ErrBadAsk
	}
	out := make([]byte, AskLen)
	binary.BigEndian.PutUint64(out[0:8], a.From)
	binary.BigEndian.PutUint32(out[8:12], a.Count)
	return out, nil
}

// DecodeAsk parses a 12-byte big-endian MsgAsk payload.
func DecodeAsk(b []byte) (Ask, error) {
	var a Ask
	if len(b) != AskLen {
		return a, ErrBadAsk
	}
	a.From = binary.BigEndian.Uint64(b[0:8])
	a.Count = binary.BigEndian.Uint32(b[8:12])
	if a.From == math.MaxUint64 || a.Count == 0 || a.Count > BatchMax {
		return Ask{}, ErrBadAsk
	}
	return a, nil
}

// Record holds one accepted block and its quorum certificate inside MsgAnswer.
type Record struct {
	Block []byte
	Cert  []byte
}

// Answer is the MsgAnswer (57 | 0x80) payload.
type Answer struct {
	From    uint64
	Tip     uint64
	Records []Record
}

// Encode serializes Answer into canonical big-endian ZAP fields.
func (a Answer) Encode() ([]byte, error) {
	if uint64(len(a.Records)) > uint64(BatchMax) {
		return nil, ErrBadAnswer
	}
	total := AnswerHeadLen
	for _, r := range a.Records {
		total += 4 + len(r.Block) + 4 + len(r.Cert)
		if uint64(total) > uint64(LinkMax) {
			return nil, ErrFrameTooLarge
		}
	}
	out := make([]byte, 0, total)
	var hdr [AnswerHeadLen]byte
	binary.BigEndian.PutUint64(hdr[0:8], a.From)
	binary.BigEndian.PutUint64(hdr[8:16], a.Tip)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(a.Records)))
	out = append(out, hdr[:]...)
	for _, r := range a.Records {
		out = appendLP(out, r.Block)
		out = appendLP(out, r.Cert)
	}
	return out, nil
}

// DecodeAnswer parses a canonical MsgAnswer payload, enforcing BatchMax,
// LinkMax, and zero trailing bytes. If maxCount > 0, it caps record count at
// min(maxCount, BatchMax).
func DecodeAnswer(b []byte, maxCount uint32) (Answer, error) {
	var a Answer
	if len(b) < AnswerHeadLen {
		return a, ErrTruncated
	}
	if uint64(len(b)) > uint64(LinkMax) {
		return a, ErrFrameTooLarge
	}
	a.From = binary.BigEndian.Uint64(b[0:8])
	a.Tip = binary.BigEndian.Uint64(b[8:16])
	n := binary.BigEndian.Uint32(b[16:20])
	capN := BatchMax
	if maxCount > 0 && maxCount < capN {
		capN = maxCount
	}
	if n > capN {
		return Answer{}, ErrBadAnswer
	}
	off := AnswerHeadLen
	a.Records = make([]Record, 0, n)
	for i := uint32(0); i < n; i++ {
		blk, next, err := readLP(b, off)
		if err != nil {
			return Answer{}, err
		}
		cert, next, err := readLP(b, next)
		if err != nil {
			return Answer{}, err
		}
		off = next
		a.Records = append(a.Records, Record{Block: blk, Cert: cert})
	}
	if off != len(b) {
		return Answer{}, ErrTrailingBytes
	}
	return a, nil
}

// ValidateTx checks that a MsgTx (58) payload is non-empty and <= TxMax.
func ValidateTx(tx []byte) error {
	if len(tx) == 0 || uint64(len(tx)) > uint64(TxMax) {
		return ErrBadTx
	}
	return nil
}

// Proposal is the MsgProposal (59) signed block proposal payload.
type Proposal struct {
	Height    uint64
	Slot      uint64
	Signature [ProposalSigSize]byte
	Block     []byte
}

// Encode serializes Proposal into canonical big-endian wire_v2 form.
func (p Proposal) Encode() ([]byte, error) {
	if len(p.Block) == 0 || uint64(len(p.Block)) > uint64(BlockMax) {
		return nil, ErrBadProposal
	}
	out := make([]byte, ProposalHead+len(p.Block))
	out[0] = ProposalVersion
	binary.BigEndian.PutUint64(out[1:9], p.Height)
	binary.BigEndian.PutUint64(out[9:17], p.Slot)
	copy(out[17:ProposalHead], p.Signature[:])
	copy(out[ProposalHead:], p.Block)
	return out, nil
}

// DecodeProposal parses and validates a MsgProposal payload.
func DecodeProposal(b []byte) (Proposal, error) {
	var p Proposal
	if len(b) <= ProposalHead {
		return p, ErrBadProposal
	}
	if uint64(len(b)) > uint64(LinkMax) {
		return p, ErrFrameTooLarge
	}
	if b[0] != ProposalVersion {
		return p, ErrBadProposal
	}
	p.Height = binary.BigEndian.Uint64(b[1:9])
	p.Slot = binary.BigEndian.Uint64(b[9:17])
	copy(p.Signature[:], b[17:ProposalHead])
	p.Block = make([]byte, len(b)-ProposalHead)
	copy(p.Block, b[ProposalHead:])
	return p, nil
}

// Vote is the 354-byte MsgVote (62) payload carrying the exact 226-byte
// LP-0117 LUX/chain/vote/v2 signed message, 20-byte NodeID, and 96-byte BLS
// signature as three length-prefixed ZAP fields.
type Vote struct {
	SignedMessage [VoteMessageLen]byte
	NodeID        [NodeIDLen]byte
	Signature     [BLSSigLen]byte
}

func validateVoteFields(msg [VoteMessageLen]byte, nodeID [NodeIDLen]byte) error {
	for i, want := range VoteDomainPrefix {
		if msg[i] != want {
			return ErrBadVote
		}
	}
	if msg[VoteMessageLen-1] > 1 {
		return ErrBadVote
	}
	if isZeroNodeID(nodeID) {
		return ErrZeroNodeID
	}
	return nil
}

// Encode serializes Vote into its exact 354-byte ZAP payload.
func (v Vote) Encode() ([]byte, error) {
	if err := validateVoteFields(v.SignedMessage, v.NodeID); err != nil {
		return nil, err
	}
	out := make([]byte, 0, VotePayloadLen)
	out = appendLP(out, v.SignedMessage[:])
	out = appendLP(out, v.NodeID[:])
	out = appendLP(out, v.Signature[:])
	return out, nil
}

// DecodeVote parses and validates a 354-byte MsgVote payload.
func DecodeVote(b []byte) (Vote, error) {
	var v Vote
	if len(b) != VotePayloadLen {
		if len(b) < VotePayloadLen {
			return v, ErrTruncated
		}
		return v, ErrTrailingBytes
	}
	msg, off, err := readLP(b, 0)
	if err != nil || len(msg) != VoteMessageLen {
		return v, ErrBadVote
	}
	node, off, err := readLP(b, off)
	if err != nil || len(node) != NodeIDLen {
		return v, ErrBadVote
	}
	sig, off, err := readLP(b, off)
	if err != nil || len(sig) != BLSSigLen {
		return v, ErrBadVote
	}
	if off != len(b) {
		return v, ErrTrailingBytes
	}
	copy(v.SignedMessage[:], msg)
	copy(v.NodeID[:], node)
	copy(v.Signature[:], sig)
	if err := validateVoteFields(v.SignedMessage, v.NodeID); err != nil {
		return Vote{}, err
	}
	return v, nil
}

// DeriveDirectionKeys derives the two directional ChaCha20-Poly1305 keys
// (initiator->responder, responder->initiator) from the PQ handshake's 32-byte
// AEADKey and 32-byte ChainID via NIST SP 800-185 cSHAKE256.
func DeriveDirectionKeys(aeadKey [32]byte, chainID [ChainIDLen]byte) (i2r, r2i [32]byte) {
	h1 := sha3.NewCShake256([]byte(keyDeriveFunc), []byte(keyCustomI2R))
	_, _ = h1.Write(aeadKey[:])
	_, _ = h1.Write(chainID[:])
	_, _ = h1.Read(i2r[:])

	h2 := sha3.NewCShake256([]byte(keyDeriveFunc), []byte(keyCustomR2I))
	_, _ = h2.Write(aeadKey[:])
	_, _ = h2.Write(chainID[:])
	_, _ = h2.Read(r2i[:])
	return i2r, r2i
}

// Sealer provides stateful directional ChaCha20-Poly1305 AEAD framing over ZAP
// frames using the PQ handshake's derived AEADKey and ChainID.
type Sealer struct {
	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD
	chainID  [ChainIDLen]byte
	sendSeq  uint64
	recvSeq  uint64
}

// NewSealer constructs a directional Sealer for either the initiator
// (isInitiator=true) or responder (isInitiator=false) side of a PQ link.
func NewSealer(aeadKey [32]byte, chainID [ChainIDLen]byte, isInitiator bool) (*Sealer, error) {
	i2r, r2i := DeriveDirectionKeys(aeadKey, chainID)
	sendKey, recvKey := r2i, i2r
	if isInitiator {
		sendKey, recvKey = i2r, r2i
	}
	sendAEAD, err := chacha20poly1305.New(sendKey[:])
	if err != nil {
		return nil, err
	}
	recvAEAD, err := chacha20poly1305.New(recvKey[:])
	if err != nil {
		return nil, err
	}
	return &Sealer{
		sendAEAD: sendAEAD,
		recvAEAD: recvAEAD,
		chainID:  chainID,
	}, nil
}

func makeNonce(seq uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	return nonce
}

func makeAAD(msgType uint8, chainID [ChainIDLen]byte) [1 + ChainIDLen]byte {
	var aad [1 + ChainIDLen]byte
	aad[0] = msgType
	copy(aad[1:], chainID[:])
	return aad
}

// SendSeq returns the next outbound sequence number.
func (s *Sealer) SendSeq() uint64 { return s.sendSeq }

// RecvSeq returns the next expected inbound sequence number.
func (s *Sealer) RecvSeq() uint64 { return s.recvSeq }

// Seal authenticates and encrypts plaintext for msgType, advancing sendSeq.
func (s *Sealer) Seal(msgType uint8, plaintext []byte) ([]byte, error) {
	if uint64(len(plaintext)) > uint64(LinkMax) {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(plaintext), LinkMax)
	}
	if s.sendSeq == math.MaxUint64 {
		return nil, ErrNonceExhausted
	}
	nonce := makeNonce(s.sendSeq)
	aad := makeAAD(msgType, s.chainID)
	ct := s.sendAEAD.Seal(nil, nonce[:], plaintext, aad[:])
	s.sendSeq++
	return ct, nil
}

// Open verifies and decrypts ciphertext for msgType, advancing recvSeq ONLY on
// successful authentication.
func (s *Sealer) Open(msgType uint8, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < int(AEADTagSize) {
		return nil, ErrCiphertextInvalid
	}
	if uint64(len(ciphertext)) > uint64(SealedLinkMax) {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(ciphertext), SealedLinkMax)
	}
	if s.recvSeq == math.MaxUint64 {
		return nil, ErrNonceExhausted
	}
	nonce := makeNonce(s.recvSeq)
	aad := makeAAD(msgType, s.chainID)
	pt, err := s.recvAEAD.Open(nil, nonce[:], ciphertext, aad[:])
	if err != nil {
		return nil, ErrDecryptFailed
	}
	s.recvSeq++
	return pt, nil
}

// WriteSealedFrame seals plaintext and writes it as a ZAP frame to w.
func (s *Sealer) WriteSealedFrame(w io.Writer, msgType uint8, plaintext []byte) error {
	ct, err := s.Seal(msgType, plaintext)
	if err != nil {
		return err
	}
	return WriteFrame(w, msgType, ct)
}

// ReadSealedFrame reads a ZAP frame from r (capped at maxPlain + AEADTagSize)
// and decrypts it under recvSeq.
func (s *Sealer) ReadSealedFrame(r io.Reader, maxPlain uint32) (uint8, []byte, error) {
	if maxPlain > LinkMax {
		maxPlain = LinkMax
	}
	msgType, ct, err := ReadFrame(r, maxPlain+AEADTagSize)
	if err != nil {
		return 0, nil, err
	}
	pt, err := s.Open(msgType, ct)
	if err != nil {
		return 0, nil, err
	}
	return msgType, pt, nil
}

func appendLP(dst, b []byte) []byte {
	var lp [4]byte
	binary.BigEndian.PutUint32(lp[:], uint32(len(b)))
	dst = append(dst, lp[:]...)
	dst = append(dst, b...)
	return dst
}

func readLP(b []byte, off int) ([]byte, int, error) {
	if off+4 > len(b) {
		return nil, 0, ErrTruncated
	}
	n := binary.BigEndian.Uint32(b[off : off+4])
	off += 4
	if uint64(n) > uint64(len(b)-off) {
		return nil, 0, ErrTruncated
	}
	out := make([]byte, n)
	copy(out, b[off:off+int(n)])
	return out, off + int(n), nil
}
