// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package wire

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/mesh/peer"
)

// SessionConfig configures an authenticated wire_v2 validator link.
type SessionConfig struct {
	Handshake   *peer.HandshakeConfig
	Local       *peer.LocalIdentity
	Channel     []byte
	Flags       uint32
	MaxFrame    uint32
	RequireAEAD bool
	Timeout     time.Duration
}

// Session is an established PQ-authenticated wire_v2 validator connection
// carrying version-negotiated, optionally AEAD-sealed ZAP consensus frames.
type Session struct {
	Conn       net.Conn
	PeerNodeID ids.NodeID
	AEADKey    [32]byte
	Negotiated Negotiated
	Sealer     *Sealer
}

// DialAndOpen runs the PQ handshake (v2 default, or v1 if AllowLegacyV1) and
// the canonical wire_v2 MsgGreeting (63) negotiation over conn.
func OpenSession(conn net.Conn, cfg SessionConfig, isIngress bool) (*Session, error) {
	if cfg.Handshake == nil || cfg.Local == nil {
		return nil, errors.New("wire: handshake config and local identity are required")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	maxFrame := cfg.MaxFrame
	if maxFrame == 0 {
		maxFrame = LinkMax
	}
	flags := cfg.Flags
	if flags == 0 {
		flags = FlagAEADSealed | FlagSignedProposal | FlagLP0117Vote
	}

	peerNodeID, aeadKey, err := peer.RunPQHandshakeConn(
		conn,
		cfg.Handshake,
		cfg.Local,
		isIngress,
		timeout,
		ids.EmptyNodeID,
		cfg.Channel,
	)
	if err != nil {
		return nil, fmt.Errorf("wire: PQ handshake failed: %w", err)
	}

	var localNodeID [NodeIDLen]byte
	copy(localNodeID[:], cfg.Local.NodeID[:])
	localGreeting := Greeting{
		WireVersion: WireVersionV2,
		Flags:       flags,
		ChainID:     cfg.Handshake.ChainID,
		MaxFrame:    maxFrame,
		NodeID:      localNodeID,
	}
	localPayload, err := localGreeting.Encode()
	if err != nil {
		return nil, fmt.Errorf("wire: encode local greeting: %w", err)
	}

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("wire: set greeting deadline: %w", err)
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	var remotePayload []byte
	var remoteType uint8
	if !isIngress {
		// Initiator sends MsgGreeting first, then reads responder's MsgGreeting.
		if err := WriteFrame(conn, MsgGreeting, localPayload); err != nil {
			return nil, fmt.Errorf("wire: write initiator greeting: %w", err)
		}
		remoteType, remotePayload, err = ReadFrame(conn, GreetingLen)
		if err != nil {
			return nil, fmt.Errorf("wire: read responder greeting: %w", err)
		}
	} else {
		// Responder reads initiator's MsgGreeting first, then sends its own.
		remoteType, remotePayload, err = ReadFrame(conn, GreetingLen)
		if err != nil {
			return nil, fmt.Errorf("wire: read initiator greeting: %w", err)
		}
		if err := WriteFrame(conn, MsgGreeting, localPayload); err != nil {
			return nil, fmt.Errorf("wire: write responder greeting: %w", err)
		}
	}
	if remoteType != MsgGreeting {
		return nil, fmt.Errorf("wire: expected MsgGreeting (%d), got %d", MsgGreeting, remoteType)
	}
	remoteGreeting, err := DecodeGreeting(remotePayload)
	if err != nil {
		return nil, fmt.Errorf("wire: decode peer greeting: %w", err)
	}

	// Bind Greeting.NodeID to the ML-DSA-65 identity proven by the PQ handshake.
	var pqPeerNode [NodeIDLen]byte
	copy(pqPeerNode[:], peerNodeID[:])
	if remoteGreeting.NodeID != pqPeerNode {
		return nil, fmt.Errorf("wire: greeting NodeID does not match PQ-authenticated peer")
	}

	neg, err := Negotiate(localGreeting, remoteGreeting, cfg.RequireAEAD)
	if err != nil {
		return nil, err
	}

	var sealer *Sealer
	if neg.AEADEnabled() {
		sealer, err = NewSealer(aeadKey, cfg.Handshake.ChainID, !isIngress)
		if err != nil {
			return nil, fmt.Errorf("wire: init AEAD sealer: %w", err)
		}
	}

	return &Session{
		Conn:       conn,
		PeerNodeID: peerNodeID,
		AEADKey:    aeadKey,
		Negotiated: neg,
		Sealer:     sealer,
	}, nil
}

// WriteMessage writes one consensus ZAP frame, sealing it with ChaCha20-Poly1305
// if FlagAEADSealed was negotiated.
func (s *Session) WriteMessage(msgType uint8, payload []byte) error {
	if uint64(len(payload)) > uint64(s.Negotiated.MaxFrame) {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), s.Negotiated.MaxFrame)
	}
	if s.Sealer != nil {
		return s.Sealer.WriteSealedFrame(s.Conn, msgType, payload)
	}
	return WriteFrame(s.Conn, msgType, payload)
}

// ReadMessage reads one consensus ZAP frame, opening it with ChaCha20-Poly1305
// if FlagAEADSealed was negotiated.
func (s *Session) ReadMessage() (uint8, []byte, error) {
	if s.Sealer != nil {
		return s.Sealer.ReadSealedFrame(s.Conn, s.Negotiated.MaxFrame)
	}
	return ReadFrame(s.Conn, s.Negotiated.MaxFrame)
}
