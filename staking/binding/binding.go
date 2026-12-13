// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package binding lets a validator whose NodeID is a classical certificate
// hash speak on a strict post-quantum network under that NodeID.
//
// A binding is the staker's certificate key signing (networkID, genesis hash, NodeID,
// ML-DSA-65 public key, sunset time). Whoever holds the roster of valid
// bindings resolves a presented ML-DSA key to the NodeID it is bound to, so
// the NodeID, the validator set and the genesis do not change; only the proof
// of identity gains a post-quantum key. A binding ends at its sunset time.
package binding

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/staking"
)

// PublicKeySize is the FIPS 204 ML-DSA-65 public key length.
const PublicKeySize = 1952

// MaxSunset is the latest instant a binding may name (2100-01-01T00:00:00Z,
// unix seconds). A sunset no clock reaches is a binding that never ends.
const MaxSunset int64 = 4102444800

// domain separates a binding signature from every other signature the
// certificate key makes (TLS, IP, handshake). The version is part of it.
const domain = "LUX/node/pq-grandfather/v2"

var (
	ErrNodeIDMismatch = errors.New("binding: NodeID is not the hash of the certificate")
	ErrBadSignature   = errors.New("binding: certificate key did not sign this binding")
	ErrBadKey         = errors.New("binding: not an ML-DSA-65 public key")
	ErrNoSunset       = errors.New("binding: a binding must end; sunset time is zero")
	ErrSunsetTooFar   = errors.New("binding: sunset time is not a reachable time")
	ErrWrongGenesis   = errors.New("binding: signed for another genesis")
)

// Binding is one staker's grandfathering proof. Every field but Sig is signed.
type Binding struct {
	NetworkID uint32     `json:"networkID"`
	Genesis   [32]byte   `json:"genesis"` // SHA-256 of the platform genesis bytes the binding is for
	NodeID    ids.NodeID `json:"nodeID"`
	MLDSA     []byte     `json:"mldsa"`  // ML-DSA-65 public key, FIPS 204 bytes
	Sunset    int64      `json:"sunset"` // unix seconds of P-chain time at which the binding stops; exclusive
	Cert      []byte     `json:"cert"`   // DER staking certificate; NodeID = hash(Cert)
	Sig       []byte     `json:"sig"`    // certificate key over message()
}

// message is the signed byte string. Every field is fixed-width or
// length-prefixed so no two bindings share an encoding.
func (b *Binding) message() []byte {
	m := make([]byte, 0, len(domain)+4+32+ids.NodeIDLen+8+4+len(b.MLDSA))
	m = append(m, domain...)
	m = binary.BigEndian.AppendUint32(m, b.NetworkID)
	m = append(m, b.Genesis[:]...)
	m = append(m, b.NodeID[:]...)
	m = binary.BigEndian.AppendUint64(m, uint64(b.Sunset))
	m = binary.BigEndian.AppendUint32(m, uint32(len(b.MLDSA)))
	return append(m, b.MLDSA...)
}

// Sign binds mldsa to the NodeID of cert for networkID until sunset. signer is
// the certificate's private key; it never leaves the caller.
func Sign(networkID uint32, genesis [32]byte, signer crypto.Signer, cert, mldsa []byte, sunset int64) (*Binding, error) {
	parsed, err := staking.ParseCertificate(cert)
	if err != nil {
		return nil, fmt.Errorf("binding: parse certificate: %w", err)
	}
	b := &Binding{
		NetworkID: networkID,
		Genesis:   genesis,
		NodeID:    ids.NodeIDFromCert(parsed),
		MLDSA:     append([]byte(nil), mldsa...),
		Sunset:    sunset,
		Cert:      append([]byte(nil), cert...),
	}
	digest := sha256.Sum256(b.message())
	if b.Sig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256); err != nil {
		return nil, fmt.Errorf("binding: sign: %w", err)
	}
	if err := b.Verify(networkID, genesis); err != nil {
		return nil, fmt.Errorf("binding: signer does not match certificate: %w", err)
	}
	return b, nil
}

// Verify checks the binding stands on its own for networkID and genesis: well-formed,
// finite, and signed by the key the NodeID commits to. It reads no chain state.
func (b *Binding) Verify(networkID uint32, genesis [32]byte) error {
	if b.NetworkID != networkID {
		return fmt.Errorf("binding: signed for network %d, this is %d", b.NetworkID, networkID)
	}
	if b.Genesis != genesis {
		return ErrWrongGenesis
	}
	if b.Sunset <= 0 {
		return ErrNoSunset
	}
	if b.Sunset > MaxSunset {
		return ErrSunsetTooFar
	}
	if len(b.MLDSA) != PublicKeySize {
		return fmt.Errorf("%w: %d bytes", ErrBadKey, len(b.MLDSA))
	}
	cert, err := staking.ParseCertificate(b.Cert)
	if err != nil {
		return fmt.Errorf("binding: parse certificate: %w", err)
	}
	if ids.NodeIDFromCert(cert) != b.NodeID {
		return ErrNodeIDMismatch
	}
	if err := staking.CheckSignature(cert, b.message(), b.Sig); err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	return nil
}
