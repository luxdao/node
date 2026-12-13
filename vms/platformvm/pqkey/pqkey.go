// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package pqkey is the P-chain's answer to "which ML-DSA-65 key speaks for this
// staker NodeID". A key reaches a NodeID two ways: a genesis binding in the
// grandfather roster, or a RegisterPQKeyTx recorded in P-chain state. Source
// merges them; the vote lane asks Source and nothing else.
package pqkey

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
	"github.com/luxfi/node/upgrade"
)

const (
	// KeyLen is the FIPS 204 ML-DSA-65 public key length.
	KeyLen = 1952
	// PoPLen is the FIPS 204 ML-DSA-65 signature length.
	PoPLen = 3309

	domain       = "LUX/node/pq-register/v1"
	rotateDomain = "LUX/node/pq-rotate/v1"
	stakeDomain  = "LUX/node/pq-stake/v1"
)

// Each ML-DSA signature of this package has its own context, so none is a
// signature of another kind or of a UTXO spend, warp message or precompile.
var (
	popCtx       = []byte("lux-pchain-pq-register-v1")
	rotatePoPCtx = []byte("lux-pchain-pq-rotate-pop-v1")
	rotateCtx    = []byte("lux-pchain-pq-rotate-auth-v1")
	stakeCtx     = []byte("lux-pchain-pq-stake-v1")
)

var (
	ErrBadKey         = errors.New("pqkey: not an ML-DSA-65 public key")
	ErrBadPoP         = errors.New("pqkey: key did not sign its own registration")
	ErrNodeIDMismatch = errors.New("pqkey: NodeID is not the hash of the certificate")
	ErrBadCertSig     = errors.New("pqkey: staking certificate key did not sign this registration")
	ErrMixedBinding   = errors.New("pqkey: NodeID is derived from the key, so certificate fields must be empty")
	ErrNotDerived     = errors.New("pqkey: no certificate and NodeID is not derived from the key")

	ErrDerivedNoRotation = errors.New("pqkey: a NodeID derived from its key is that key's identity and cannot be rotated")
	ErrBadRotation       = errors.New("pqkey: the current key did not authorize this replacement")
	ErrSameKey           = errors.New("pqkey: the replacement is the current key")
	ErrBadStakeProof     = errors.New("pqkey: key did not sign this stake for its derived NodeID")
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
//
// It is the one view of "who has a key": the vote lane asks it at a block's
// height, the readiness guard through Keyed on the state a tx executes in.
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

// Current is a chain state's registry as it stands now, pending registrations
// included (state.Chain.GetPQKey).
type Current interface {
	GetPQKey(nodeID ids.NodeID) ([]byte, bool)
}

type current struct{ Current }

func (c current) PQKeyAt(id ids.NodeID, _ uint64) ([]byte, bool) { return c.GetPQKey(id) }

// Keyed is the Merge view of a chain state mid-block: the registry is st as it
// stands, the roster is judged at the block time at with the stake read at
// height. A NodeID is keyed here exactly when the vote lane would find its key.
func Keyed(st Current, roster Granted, at time.Time, height uint64) func(ids.NodeID) bool {
	m := Merge(current{st}, roster, func(uint64) (time.Time, error) { return at, nil })
	return func(id ids.NodeID) bool {
		_, ok := m.PQKeyOf(id, height)
		return ok
	}
}

// Squatted reports whether NodeID is the derived identity of a key the genesis
// roster publishes: anyone can stake it, only the key's holder can prove it.
func Squatted(roster Granted, nodeID ids.NodeID) bool {
	o, ok := roster.(interface{ OwnNodeIDs() set.Set[ids.NodeID] })
	return ok && o.OwnNodeIDs().Contains(nodeID)
}

// StakeMessage is what a key signs to stake under its own derived NodeID: the
// network, the NodeID, the key and the UTXOs the stake spends, so the proof
// cannot be replayed in a stake of someone else's funds.
func StakeMessage(networkID uint32, nodeID ids.NodeID, key []byte, inputs set.Set[ids.ID]) []byte {
	in := inputs.List()
	slices.SortFunc(in, func(a, b ids.ID) int { return bytes.Compare(a[:], b[:]) })
	h := sha256.New()
	for _, id := range in {
		h.Write(id[:])
	}
	m := append([]byte(stakeDomain), byte(networkID>>24), byte(networkID>>16), byte(networkID>>8), byte(networkID))
	m = append(m, nodeID[:]...)
	m = append(m, h.Sum(nil)...)
	return append(m, key...)
}

// ProveStake is key's proof that it stakes under its own derived NodeID.
func ProveStake(sk *mldsa.PrivateKey, networkID uint32, nodeID ids.NodeID, inputs set.Set[ids.ID]) ([]byte, error) {
	return sk.SignCtx(rand.Reader, StakeMessage(networkID, nodeID, sk.PublicKey.Bytes(), inputs), stakeCtx)
}

// VerifyStake checks that key is the key NodeID derives from and signed this stake.
func VerifyStake(networkID uint32, nodeID ids.NodeID, key, pop []byte, inputs set.Set[ids.ID]) error {
	if len(key) != KeyLen {
		return fmt.Errorf("%w: %d bytes", ErrBadKey, len(key))
	}
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, key)
	if err != nil || own != nodeID {
		return ErrNotDerived
	}
	pub, err := mldsa.PublicKeyFromBytes(key, mldsa.MLDSA65)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadKey, err)
	}
	if len(pop) != PoPLen || !pub.VerifySignatureCtx(StakeMessage(networkID, nodeID, key, inputs), pop, stakeCtx) {
		return ErrBadStakeProof
	}
	return nil
}

// Registration binds a key to a NodeID by exactly one of two paths. A classical
// NodeID is the hash of the staking certificate, and the certificate key signs
// the registration too (Cert, CertSig). A native post-quantum NodeID is derived
// from the key itself, so the key's proof of possession is the whole binding and
// Cert and CertSig must be empty. A NodeID that already has a key is rebound by
// a third path, rotation: the current key signs the replacement (OldSig) and
// Cert and CertSig are empty; Verify refuses it, VerifyRotation checks it.
type Registration struct {
	NetworkID uint32
	NodeID    ids.NodeID
	Key       []byte // ML-DSA-65 public key
	PoP       []byte // Key's signature over Message, context popCtx
	Cert      []byte // DER staking certificate; NodeID = hash(Cert); empty on the derived path
	CertSig   []byte // certificate key's signature over Message; empty on the derived path
	OldSig    []byte // current key's signature over RotationMessage; rotation only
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
	if len(r.OldSig) != 0 {
		return ErrMixedBinding
	}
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

// RotationMessage is signed by the replacement (proof of possession) and by the
// key being replaced (authorization). It names the network, the NodeID, the
// hash of the current key and the replacement. A key is never registered twice,
// so the current key's hash is a nonce: once replaced, the authorization is dead.
func (r *Registration) RotationMessage(oldKey []byte) []byte {
	h := sha256.Sum256(oldKey)
	m := make([]byte, 0, len(rotateDomain)+4+ids.NodeIDLen+len(h)+KeyLen)
	m = append(m, rotateDomain...)
	m = append(m, byte(r.NetworkID>>24), byte(r.NetworkID>>16), byte(r.NetworkID>>8), byte(r.NetworkID))
	m = append(m, r.NodeID[:]...)
	m = append(m, h[:]...)
	return append(m, r.Key...)
}

// VerifyRotation checks that r replaces oldKey, the NodeID's current key: the
// new key is a key and signed the replacement, and oldKey authorized it. A
// NodeID derived from its key is that key's identity and cannot be rotated.
func (r *Registration) VerifyRotation(oldKey []byte) error {
	if len(r.Cert) != 0 || len(r.CertSig) != 0 {
		return ErrMixedBinding
	}
	if len(r.Key) != KeyLen {
		return fmt.Errorf("%w: %d bytes", ErrBadKey, len(r.Key))
	}
	if bytes.Equal(r.Key, oldKey) {
		return ErrSameKey
	}
	if own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, oldKey); err == nil && own == r.NodeID {
		return ErrDerivedNoRotation
	}
	newPub, err := mldsa.PublicKeyFromBytes(r.Key, mldsa.MLDSA65)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadKey, err)
	}
	oldPub, err := mldsa.PublicKeyFromBytes(oldKey, mldsa.MLDSA65)
	if err != nil {
		return fmt.Errorf("%w: current key: %v", ErrBadKey, err)
	}
	msg := r.RotationMessage(oldKey)
	if len(r.PoP) != PoPLen || !newPub.VerifySignatureCtx(msg, r.PoP, rotatePoPCtx) {
		return ErrBadPoP
	}
	if len(r.OldSig) != PoPLen || !oldPub.VerifySignatureCtx(msg, r.OldSig, rotateCtx) {
		return ErrBadRotation
	}
	return nil
}

// Rotate builds the replacement of oldSK's key by newSK's under nodeID.
func Rotate(networkID uint32, nodeID ids.NodeID, oldSK, newSK *mldsa.PrivateKey) (*Registration, error) {
	r := &Registration{NetworkID: networkID, NodeID: nodeID, Key: newSK.PublicKey.Bytes()}
	msg := r.RotationMessage(oldSK.PublicKey.Bytes())
	var err error
	if r.PoP, err = newSK.SignCtx(rand.Reader, msg, rotatePoPCtx); err != nil {
		return nil, fmt.Errorf("pqkey: prove: %w", err)
	}
	if r.OldSig, err = oldSK.SignCtx(rand.Reader, msg, rotateCtx); err != nil {
		return nil, fmt.Errorf("pqkey: authorize: %w", err)
	}
	return r, r.VerifyRotation(oldSK.PublicKey.Bytes())
}

var (
	ErrRosterRequired = errors.New("pqkey: this network's P-chain rules compile in a genesis roster, and none was supplied")
	ErrRosterDigest   = errors.New("pqkey: genesis roster is not the one compiled into this network's P-chain rules")
)

// Pinned is the roster a network's P-chain may judge blocks by. A network whose
// rules compile in a roster digest gets the supplied roster only if it has
// exactly that digest, and refuses to start without one; a network with no
// compiled digest has no roster whatever the node is configured with. Block
// validity therefore never depends on node configuration.
func Pinned(networkID uint32, roster *binding.Roster) (Granted, error) {
	want, ok := upgrade.RosterDigestFor(networkID)
	return pin(want, ok, roster)
}

func pin(want [32]byte, compiled bool, roster *binding.Roster) (Granted, error) {
	if !compiled {
		return nil, nil
	}
	if roster == nil {
		return nil, ErrRosterRequired
	}
	if got := roster.Digest(); got != want {
		return nil, fmt.Errorf("%w: have %x, want %x", ErrRosterDigest, got, want)
	}
	return roster, nil
}
