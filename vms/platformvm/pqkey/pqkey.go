// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package pqkey is the P-chain's answer to "which ML-DSA-65 key speaks for this
// staker NodeID". A key reaches a NodeID two ways: a genesis binding in the
// grandfather roster, or a RegisterPQKeyTx recorded in P-chain state. Source
// merges them; the vote lane asks Source and nothing else.
package pqkey

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/staking"
)

const (
	// KeyLen is the FIPS 204 ML-DSA-65 public key length.
	KeyLen = 1952
	// PoPLen is the FIPS 204 ML-DSA-65 signature length.
	PoPLen = 3309

	domain = "LUX/node/pq-register/v1"
)

// popCtx separates the key's proof of possession from every other ML-DSA
// signature (UTXO spends, warp, precompiles).
var popCtx = []byte("lux-pchain-pq-register-v1")

var (
	ErrBadKey         = errors.New("pqkey: not an ML-DSA-65 public key")
	ErrBadPoP         = errors.New("pqkey: key did not sign its own registration")
	ErrNodeIDMismatch = errors.New("pqkey: NodeID is not the hash of the certificate")
	ErrBadCertSig     = errors.New("pqkey: staking certificate key did not sign this registration")
	ErrMixedBinding   = errors.New("pqkey: NodeID is derived from the key, so certificate fields must be empty")
	ErrNotDerived     = errors.New("pqkey: no certificate and NodeID is not derived from the key")
)

// Source is the merged view of NodeID to ML-DSA key.
//
// PQKeyOf is a function of the P-chain at height alone: a key registered by a
// block above height is not visible at height, so every node gives a block the
// same answer. The returned key is a copy the caller owns.
type Source interface {
	PQKeyOf(nodeID ids.NodeID, height uint64) (pub []byte, ok bool)
}

// Registered is the P-chain state's registry (state.State.PQKeyAt).
type Registered interface {
	PQKeyAt(nodeID ids.NodeID, height uint64) ([]byte, bool)
}

// Granted is the genesis grandfather roster (binding.Roster.Key).
type Granted interface {
	Key(nodeID ids.NodeID) ([]byte, bool)
	// Bound is the NodeID a key is bound to, so one key never speaks for two.
	Bound(mldsa []byte) (ids.NodeID, bool)
}

// Binder is a roster that also knows when a binding lapses
// (binding.Roster.ResolveAt): bound is false once the binding has sunset
// without the grandfather hold.
type Binder interface {
	Granted
	ResolveAt(ctx context.Context, mldsa []byte, at time.Time, height uint64) (ids.NodeID, bool, error)
}

// TimeAt is the P-chain block time at a height, the same on every node.
type TimeAt func(height uint64) (time.Time, error)

type merged struct {
	registry Registered
	roster   Granted
	timeAt   TimeAt
}

// Merge answers from the roster first and from the registry otherwise: a
// NodeID the genesis roster names keeps its bound key, and the registry can
// neither replace nor shadow it. A Binder roster is asked whether the binding
// still stands at that height's block time; if not, or if that cannot be
// told, no key is served from either arm. Either source may be nil.
func Merge(registry Registered, roster Granted, timeAt TimeAt) Source {
	return merged{registry: registry, roster: roster, timeAt: timeAt}
}

func (m merged) PQKeyOf(nodeID ids.NodeID, height uint64) ([]byte, bool) {
	if m.roster != nil {
		if k, ok := m.roster.Key(nodeID); ok {
			if b, isBinder := m.roster.(Binder); isBinder {
				if m.timeAt == nil {
					return nil, false
				}
				at, err := m.timeAt(height)
				if err != nil {
					return nil, false
				}
				if _, live, err := b.ResolveAt(context.Background(), k, at, height); err != nil || !live {
					return nil, false
				}
			}
			return append([]byte(nil), k...), true
		}
	}
	if m.registry != nil {
		if k, ok := m.registry.PQKeyAt(nodeID, height); ok {
			return append([]byte(nil), k...), true
		}
	}
	return nil, false
}

// Registration binds a key to a NodeID by exactly one of two paths. A classical
// NodeID is the hash of the staking certificate, and the certificate key signs
// the registration too (Cert, CertSig). A native post-quantum NodeID is derived
// from the key itself, so the key's proof of possession is the whole binding and
// Cert and CertSig must be empty.
type Registration struct {
	NetworkID uint32
	NodeID    ids.NodeID
	Key       []byte // ML-DSA-65 public key
	PoP       []byte // Key's signature over Message, context popCtx
	Cert      []byte // DER staking certificate; NodeID = hash(Cert); empty on the derived path
	CertSig   []byte // certificate key's signature over Message; empty on the derived path
}

// Message is the signed byte string; every field is fixed-width.
func (r *Registration) Message() []byte {
	m := make([]byte, 0, len(domain)+4+ids.NodeIDLen+KeyLen)
	m = append(m, domain...)
	m = append(m, byte(r.NetworkID>>24), byte(r.NetworkID>>16), byte(r.NetworkID>>8), byte(r.NetworkID))
	m = append(m, r.NodeID[:]...)
	return append(m, r.Key...)
}

// Derived reports whether NodeID is the ML-DSA-derived identity of Key.
func (r *Registration) Derived() bool {
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, r.Key)
	return err == nil && own == r.NodeID
}

// Verify checks the registration stands on its own: the key is a key, it signed
// the registration, and exactly one binding path ties it to the NodeID. It reads
// no chain state.
func (r *Registration) Verify() error {
	if len(r.Key) != KeyLen {
		return fmt.Errorf("%w: %d bytes", ErrBadKey, len(r.Key))
	}
	pub, err := mldsa.PublicKeyFromBytes(r.Key, mldsa.MLDSA65)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadKey, err)
	}
	msg := r.Message()
	if len(r.PoP) != PoPLen || !pub.VerifySignatureCtx(msg, r.PoP, popCtx) {
		return ErrBadPoP
	}
	hasCert := len(r.Cert) != 0 || len(r.CertSig) != 0
	if r.Derived() {
		if hasCert {
			return ErrMixedBinding
		}
		return nil
	}
	if !hasCert {
		return ErrNotDerived
	}
	cert, err := staking.ParseCertificate(r.Cert)
	if err != nil {
		return fmt.Errorf("pqkey: parse certificate: %w", err)
	}
	if ids.NodeIDFromCert(cert) != r.NodeID {
		return ErrNodeIDMismatch
	}
	if err := staking.CheckSignature(cert, msg, r.CertSig); err != nil {
		return fmt.Errorf("%w: %v", ErrBadCertSig, err)
	}
	return nil
}

// Derive builds the registration of sk's public key under its own derived
// NodeID: no certificate involved.
func Derive(networkID uint32, sk *mldsa.PrivateKey) (*Registration, error) {
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, sk.PublicKey.Bytes())
	if err != nil {
		return nil, fmt.Errorf("pqkey: derive: %w", err)
	}
	r := &Registration{NetworkID: networkID, NodeID: own, Key: sk.PublicKey.Bytes()}
	if r.PoP, err = Prove(sk, r); err != nil {
		return nil, fmt.Errorf("pqkey: prove: %w", err)
	}
	return r, r.Verify()
}

// Sign builds the registration of sk's public key under the NodeID of cert.
// signer is the staking certificate's private key; it never leaves the caller.
func Sign(networkID uint32, signer crypto.Signer, cert []byte, sk *mldsa.PrivateKey) (*Registration, error) {
	parsed, err := staking.ParseCertificate(cert)
	if err != nil {
		return nil, fmt.Errorf("pqkey: parse certificate: %w", err)
	}
	r := &Registration{
		NetworkID: networkID,
		NodeID:    ids.NodeIDFromCert(parsed),
		Key:       sk.PublicKey.Bytes(),
		Cert:      append([]byte(nil), cert...),
	}
	if r.PoP, err = Prove(sk, r); err != nil {
		return nil, fmt.Errorf("pqkey: prove: %w", err)
	}
	digest := sha256.Sum256(r.Message())
	if r.CertSig, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256); err != nil {
		return nil, fmt.Errorf("pqkey: sign: %w", err)
	}
	return r, r.Verify()
}

// Prove returns the key's proof of possession for r. r.Key must be sk's key.
func Prove(sk *mldsa.PrivateKey, r *Registration) ([]byte, error) {
	return sk.SignCtx(rand.Reader, r.Message(), popCtx)
}
