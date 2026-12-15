// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

// Package mixed_quorum provides the canonical cross-client validator-mesh wire
// bridge codec and heterogeneous quorum test harness (Go <-> Rust <-> C++).
//
// It implements the exact wire surface shared by Go luxfi/node, Rust
// lux-rs/node (wire.rs + luxd.rs::quorum), and C++ lux-cpp/node
// (peer_wire.hpp + peer.cpp):
//   - mTLS 1.3 (X25519MLKEM768) + RFC 5705 exporter ("EXPERIMENTAL lux pq handshake v2")
//   - PQHandshake V2 (0x02, INIT -> RESP -> FINISH) via mesh/peer.RunPQHandshakeConn
//   - node/zap/p2p stream framing: [4B BE len = 1 + len(body)][1B tag][body]
//   - Tag::Gossip (24) carrying the "LXQ\x01" Quasar vote/cert envelope
package mixed_quorum

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"

	"github.com/luxfi/ids"
)

// Canonical node/zap/p2p frame tags (luxfi/proto node/zap/p2p codec.go,
// mirrored in lux-rs/node/src/wire.rs and lux-cpp/node/include/lux/node/peer_wire.hpp).
const (
	TagCompressedZstd uint8 = 1
	TagPing           uint8 = 2
	TagPong           uint8 = 3
	TagHandshake      uint8 = 4
	TagGetPeerList    uint8 = 5
	TagPeerList       uint8 = 6
	TagGetAncestors   uint8 = 15
	TagAncestors      uint8 = 16
	TagGet            uint8 = 17
	TagPut            uint8 = 18
	TagPushQuery      uint8 = 19
	TagPullQuery      uint8 = 20
	TagChits          uint8 = 21
	TagRequest        uint8 = 22
	TagResponse       uint8 = 23
	TagGossip         uint8 = 24
	TagError          uint8 = 25

	// MaxP2PFrameSize matches constants.DefaultMaxMessageSize (2 MiB).
	MaxP2PFrameSize uint32 = 2 * 1024 * 1024
)

// Canonical Quasar app-gossip envelope (chains/quorum.go:522-558,
// lux-rs/node/src/luxd.rs::quorum, lux-cpp/node/src/peer.cpp:274).
var QuorumGossipMagic = [4]byte{'L', 'X', 'Q', 0x01}

const (
	QuorumKindVote uint8 = 1
	QuorumKindCert uint8 = 2
)

var (
	ErrFrameTooLarge    = errors.New("mixed_quorum: p2p frame exceeds 2 MiB cap")
	ErrFrameTruncated   = errors.New("mixed_quorum: p2p frame truncated")
	ErrNotQuorumGossip  = errors.New("mixed_quorum: not an LXQ\\x01 quorum gossip envelope")
	ErrMalformedVote    = errors.New("mixed_quorum: malformed signed vote payload")
	ErrHIP1482Placement = errors.New("mixed_quorum: HIP-1482 BFT failure-domain violation")
)

// WriteP2PFrame writes one canonical node/zap/p2p frame:
// [4B BE len = 1 + len(body)][1B tag][body].
func WriteP2PFrame(w io.Writer, tag uint8, body []byte) error {
	total := uint32(1 + len(body))
	if total > MaxP2PFrameSize+1 {
		return fmt.Errorf("%w: %d", ErrFrameTooLarge, total)
	}
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[0:4], total)
	hdr[4] = tag
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		if _, err := w.Write(body); err != nil {
			return err
		}
	}
	return nil
}

// ReadP2PFrame reads one canonical node/zap/p2p frame.
func ReadP2PFrame(r io.Reader) (tag uint8, body []byte, err error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return 0, nil, ErrFrameTruncated
	}
	if n > MaxP2PFrameSize+1 {
		return 0, nil, fmt.Errorf("%w: %d", ErrFrameTooLarge, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

// WireWriter encodes positional big-endian node/zap/p2p fields matching
// lux-rs/node/src/wire.rs and lux-cpp/node/include/lux/node/peer_wire.hpp.
type WireWriter struct {
	buf []byte
}

func (w *WireWriter) U8(v uint8) { w.buf = append(w.buf, v) }
func (w *WireWriter) Bool(v bool) {
	if v {
		w.buf = append(w.buf, 1)
	} else {
		w.buf = append(w.buf, 0)
	}
}
func (w *WireWriter) U32(v uint32) { w.buf = binary.BigEndian.AppendUint32(w.buf, v) }
func (w *WireWriter) U64(v uint64) { w.buf = binary.BigEndian.AppendUint64(w.buf, v) }
func (w *WireWriter) Bytes(b []byte) {
	w.U32(uint32(len(b)))
	w.buf = append(w.buf, b...)
}
func (w *WireWriter) Text(s string) { w.Bytes([]byte(s)) }
func (w *WireWriter) Finish() []byte {
	out := make([]byte, len(w.buf))
	copy(out, w.buf)
	return out
}

// WireReader decodes positional big-endian node/zap/p2p fields.
type WireReader struct {
	buf []byte
	off int
}

func NewWireReader(b []byte) *WireReader { return &WireReader{buf: b} }
func (r *WireReader) Remaining() int     { return len(r.buf) - r.off }

func (r *WireReader) U32() (uint32, error) {
	if r.Remaining() < 4 {
		return 0, ErrFrameTruncated
	}
	v := binary.BigEndian.Uint32(r.buf[r.off : r.off+4])
	r.off += 4
	return v, nil
}

func (r *WireReader) U64() (uint64, error) {
	if r.Remaining() < 8 {
		return 0, ErrFrameTruncated
	}
	v := binary.BigEndian.Uint64(r.buf[r.off : r.off+8])
	r.off += 8
	return v, nil
}

func (r *WireReader) Bytes() ([]byte, error) {
	n, err := r.U32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(r.Remaining()) {
		return nil, ErrFrameTruncated
	}
	out := make([]byte, n)
	copy(out, r.buf[r.off:r.off+int(n)])
	r.off += int(n)
	return out, nil
}

// EncodeQuorumGossip wraps a vote or cert payload in the canonical LXQ\x01
// app-gossip envelope: "LXQ\x01" || kind(1) || outerBlockID(32) || payload.
func EncodeQuorumGossip(kind uint8, outerBlockID ids.ID, payload []byte) []byte {
	out := make([]byte, 0, 4+1+32+len(payload))
	out = append(out, QuorumGossipMagic[:]...)
	out = append(out, kind)
	out = append(out, outerBlockID[:]...)
	out = append(out, payload...)
	return out
}

// DecodeQuorumGossip parses an LXQ\x01 app-gossip envelope.
func DecodeQuorumGossip(data []byte) (kind uint8, outerBlockID ids.ID, payload []byte, err error) {
	if len(data) < 37 || [4]byte{data[0], data[1], data[2], data[3]} != QuorumGossipMagic {
		return 0, ids.Empty, nil, ErrNotQuorumGossip
	}
	kind = data[4]
	if kind != QuorumKindVote && kind != QuorumKindCert {
		return 0, ids.Empty, nil, ErrNotQuorumGossip
	}
	copy(outerBlockID[:], data[5:37])
	payload = data[37:]
	return kind, outerBlockID, payload, nil
}

// EncodeSignedVotePayload encodes nodeID(20) || u32BE(len(sig)) || sig,
// byte-identical to chains/quorum.go, lux-rs/node/src/luxd.rs::quorum::vote,
// and lux-cpp/node/src/peer.cpp:265.
func EncodeSignedVotePayload(nodeID ids.NodeID, sig []byte) []byte {
	out := make([]byte, 0, 20+4+len(sig))
	out = append(out, nodeID[:]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(sig)))
	out = append(out, sig...)
	return out
}

// DecodeSignedVotePayload decodes nodeID(20) || u32BE(len(sig)) || sig strictly
// (no trailing bytes permitted).
func DecodeSignedVotePayload(payload []byte) (ids.NodeID, []byte, error) {
	if len(payload) < 24 {
		return ids.EmptyNodeID, nil, ErrMalformedVote
	}
	var nodeID ids.NodeID
	copy(nodeID[:], payload[0:20])
	sigLen := binary.BigEndian.Uint32(payload[20:24])
	if int(sigLen) != len(payload)-24 {
		return ids.EmptyNodeID, nil, ErrMalformedVote
	}
	sig := make([]byte, sigLen)
	copy(sig, payload[24:])
	return nodeID, sig, nil
}

// EncodeGossipFrame builds the body of a Tag::Gossip (24) frame carrying chainID + appBytes.
func EncodeGossipFrame(chainID ids.ID, appBytes []byte) []byte {
	var w WireWriter
	w.Bytes(chainID[:])
	w.Bytes(appBytes)
	return w.Finish()
}

// DecodeGossipFrame parses the body of a Tag::Gossip (24) frame.
func DecodeGossipFrame(body []byte) (ids.ID, []byte, error) {
	r := NewWireReader(body)
	rawChain, err := r.Bytes()
	if err != nil || len(rawChain) != 32 {
		return ids.Empty, nil, ErrFrameTruncated
	}
	appBytes, err := r.Bytes()
	if err != nil {
		return ids.Empty, nil, err
	}
	var cid ids.ID
	copy(cid[:], rawChain)
	return cid, appBytes, nil
}

// EncodePushQuery builds a Tag::PushQuery (19) frame body.
func EncodePushQuery(chainID ids.ID, requestID uint32, deadline uint64, container []byte) []byte {
	var w WireWriter
	w.Bytes(chainID[:])
	w.U32(requestID)
	w.U64(deadline)
	w.Bytes(container)
	return w.Finish()
}

// DecodePushQuery parses a Tag::PushQuery (19) frame body.
func DecodePushQuery(body []byte) (chainID ids.ID, requestID uint32, deadline uint64, container []byte, err error) {
	r := NewWireReader(body)
	rawChain, err := r.Bytes()
	if err != nil || len(rawChain) != 32 {
		return ids.Empty, 0, 0, nil, ErrFrameTruncated
	}
	copy(chainID[:], rawChain)
	if requestID, err = r.U32(); err != nil {
		return ids.Empty, 0, 0, nil, err
	}
	if deadline, err = r.U64(); err != nil {
		return ids.Empty, 0, 0, nil, err
	}
	if container, err = r.Bytes(); err != nil {
		return ids.Empty, 0, 0, nil, err
	}
	return chainID, requestID, deadline, container, nil
}

// EncodeChits builds a Tag::Chits (21) frame body matching luxd & peer.cpp:170.
func EncodeChits(chainID ids.ID, requestID uint32, preferred, preferredAtHeight, accepted ids.ID, acceptedHeight uint64) []byte {
	var w WireWriter
	w.Bytes(chainID[:])
	w.U32(requestID)
	w.Bytes(preferred[:])
	w.Bytes(preferredAtHeight[:])
	w.Bytes(accepted[:])
	w.U64(acceptedHeight)
	return w.Finish()
}

// GenerateStakingTLSCert creates an ephemeral self-signed P-256 staking TLS
// certificate accepted by mesh/peer.ValidateCertificate.
func GenerateStakingTLSCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, nil
}

// ValidateHIP1482Placement enforces HIP-1482 Section 2: an n-validator equal-weight
// BFT quorum requiring floor(2n/3)+1 votes cannot tolerate single-host loss if
// placed on fewer than n independent failure domains when n=4 (putting 4 validators
// on 3 physical hosts leaves a 2-validator host whose loss drops quorum to 2/4 < 3/4).
func ValidateHIP1482Placement(validatorHosts []string) error {
	n := len(validatorHosts)
	if n < 4 {
		return fmt.Errorf("%w: need at least 4 validators for BFT (got %d)", ErrHIP1482Placement, n)
	}
	quorum := (2*n)/3 + 1
	perHost := map[string]int{}
	for _, h := range validatorHosts {
		perHost[h]++
	}
	for host, count := range perHost {
		remaining := n - count
		if remaining < quorum {
			return fmt.Errorf("%w: host %q carries %d of %d validators; single-host loss leaves %d < quorum %d",
				ErrHIP1482Placement, host, count, n, remaining, quorum)
		}
	}
	return nil
}
