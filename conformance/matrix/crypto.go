// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/luxfi/consensus/config"
	"github.com/luxfi/consensus/engine/chain"
	"github.com/luxfi/consensus/protocol/quasar"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"golang.org/x/crypto/sha3"
)

// CheckReceipt records one executed invariant check with honest evidence.
type CheckReceipt struct {
	ID         string  `json:"id"`
	Category   string  `json:"category"`
	Verdict    Verdict `json:"verdict"`
	Evidence   string  `json:"evidence"`
	DurationMs int64   `json:"duration_ms"`
}

// CryptoReport aggregates the cross-client cryptographic, envelope determinism,
// RFC-6962 Merkle, and anti-equivocation (vote-guard / votes.zapdb) checks.
type CryptoReport struct {
	Verdict Verdict        `json:"verdict"`
	Checks  []CheckReceipt `json:"checks"`
}

// SigningPreimage constructs the canonical domain-separated consensus signing
// preimage for (env, height, round, blockHash):
//
//	u16_be(len(domain_tag)) || domain_tag || u32_be(network_id) ||
//	u64_be(evm_chain_id) || u64_be(height) || u32_be(round) || block_hash[32]
//
// Length-prefixing domain_tag makes the encoding injective across all 9
// environments and prevents cross-field boundary-shifting attacks.
func SigningPreimage(env EnvSpec, height uint64, round uint32, blockHash [32]byte) []byte {
	tag := []byte(env.SigningDomainTag)
	buf := make([]byte, 0, 2+len(tag)+4+8+8+4+32)
	var u16 [2]byte
	var u32 [4]byte
	var u64 [8]byte

	binary.BigEndian.PutUint16(u16[:], uint16(len(tag)))
	buf = append(buf, u16[:]...)
	buf = append(buf, tag...)

	binary.BigEndian.PutUint32(u32[:], env.NetworkID)
	buf = append(buf, u32[:]...)

	binary.BigEndian.PutUint64(u64[:], env.EVMChainID)
	buf = append(buf, u64[:]...)

	binary.BigEndian.PutUint64(u64[:], height)
	buf = append(buf, u64[:]...)

	binary.BigEndian.PutUint32(u32[:], round)
	buf = append(buf, u32[:]...)

	buf = append(buf, blockHash[:]...)
	return buf
}

// deterministicReader provides a reproducible entropy stream for test vector
// generation inside deterministic conformance self-checks (never used for
// production keys).
type deterministicReader struct {
	seed    [32]byte
	counter uint64
	buf     []byte
}

func newDeterministicReader(label string) *deterministicReader {
	return &deterministicReader{seed: sha256.Sum256([]byte(label))}
}

func (r *deterministicReader) Read(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		if len(r.buf) == 0 {
			h := sha3.NewShake256()
			h.Write(r.seed[:])
			var ctr [8]byte
			binary.BigEndian.PutUint64(ctr[:], r.counter)
			h.Write(ctr[:])
			r.counter++
			chunk := make([]byte, 64)
			_, _ = h.Read(chunk)
			r.buf = chunk
		}
		n := copy(p[written:], r.buf)
		r.buf = r.buf[n:]
		written += n
	}
	return written, nil
}

// RunCryptoSuite executes all cross-client cryptographic, envelope determinism,
// RFC-6962 weighted Merkle, Hanzo receipt, and durable anti-equivocation checks.
func RunCryptoSuite(envs []EnvSpec) CryptoReport {
	checks := []CheckReceipt{
		checkDomainSeparatedPreimages(envs),
		checkQuasarRoundDigestIsolation(envs),
		checkMLDSA65DeterminismAndDomainIsolation(envs),
		checkRFC6962WeightedMerkleInvariants(),
		checkHanzoReceiptEnvelopeDeterminism(envs),
		checkVoteGuardAntiEquivocationNonRegression(envs),
	}
	overall := VerdictPass
	for _, c := range checks {
		if c.Verdict == VerdictFail {
			overall = VerdictFail
			break
		}
	}
	return CryptoReport{Verdict: overall, Checks: checks}
}

func checkDomainSeparatedPreimages(envs []EnvSpec) CheckReceipt {
	start := time.Now()
	bh := fixedBlockHash(0xA5)
	seenKeccak := make(map[string]string, len(envs))
	seenSHA256 := make(map[string]string, len(envs))

	// Check Keccak-256 known-answer test (NIST/Ethereum empty string vector)
	// so every client shares exact legacy Keccak-256 (0x01 pad, NOT SHA3-256 0x06).
	const wantEmptyKeccak = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
	if got := Keccak256Hex(nil); got != wantEmptyKeccak {
		return CheckReceipt{
			ID:         "crypto.keccak256_and_domain_preimages",
			Category:   "crypto",
			Verdict:    VerdictFail,
			Evidence:   fmt.Sprintf("Keccak256('')=%s != canonical %s", got, wantEmptyKeccak),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	for _, env := range envs {
		preA := SigningPreimage(env, 42, 1, bh)
		preB := SigningPreimage(env, 42, 1, bh)
		if !bytes.Equal(preA, preB) {
			return CheckReceipt{
				ID:         "crypto.keccak256_and_domain_preimages",
				Category:   "crypto",
				Verdict:    VerdictFail,
				Evidence:   fmt.Sprintf("non-deterministic preimage for %s", env.Key()),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		k := Keccak256Hex(preA)
		if prev, dup := seenKeccak[k]; dup {
			return CheckReceipt{
				ID:         "crypto.keccak256_and_domain_preimages",
				Category:   "crypto",
				Verdict:    VerdictFail,
				Evidence:   fmt.Sprintf("Keccak-256 preimage collision %s between %s and %s", k, prev, env.Key()),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		seenKeccak[k] = env.Key()

		s := sha256.Sum256(preA)
		sHex := hex.EncodeToString(s[:])
		if prev, dup := seenSHA256[sHex]; dup {
			return CheckReceipt{
				ID:         "crypto.keccak256_and_domain_preimages",
				Category:   "crypto",
				Verdict:    VerdictFail,
				Evidence:   fmt.Sprintf("SHA-256 preimage collision %s between %s and %s", sHex, prev, env.Key()),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		seenSHA256[sHex] = env.Key()
	}

	return CheckReceipt{
		ID:       "crypto.keccak256_and_domain_preimages",
		Category: "crypto",
		Verdict:  VerdictPass,
		Evidence: fmt.Sprintf("Keccak-256 KAT verified (%s); %d/%d distinct Keccak-256 & SHA-256 domain-separated preimages",
			wantEmptyKeccak[:18]+"...", len(seenKeccak), len(envs)),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func checkQuasarRoundDigestIsolation(envs []EnvSpec) CheckReceipt {
	start := time.Now()
	seen := make(map[[32]byte]string, len(envs))
	var parent [32]byte
	var root48 [48]byte
	for i := range parent {
		parent[i] = byte(i + 1)
	}
	for i := range root48 {
		root48[i] = byte(i + 17)
	}

	for _, env := range envs {
		d, err := quasar.ComputeRoundDigest(
			1,
			config.HashSuiteSHA3NIST,
			config.IdentitySchemeMLDSA65,
			config.SigSchemeMLDSA65,
			config.ProofPolicySTARKFRISHA3PQ,
			config.ProofBackendDirectWeightedQuorum,
			config.ProofFormatDirectWeightedQuorumV1,
			config.VerifierDirectWeightedQuorumPQ,
			1,
			env.NetworkID,
			uint32(env.EVMChainID),
			1, 100, 0,
			parent,
			root48, root48, root48, root48, root48, root48, root48, root48, root48,
		)
		if err != nil {
			return CheckReceipt{
				ID:         "crypto.quasar_round_digest_isolation",
				Category:   "crypto",
				Verdict:    VerdictFail,
				Evidence:   fmt.Sprintf("ComputeRoundDigest failed for %s: %v", env.Key(), err),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		if prev, dup := seen[d]; dup {
			return CheckReceipt{
				ID:         "crypto.quasar_round_digest_isolation",
				Category:   "crypto",
				Verdict:    VerdictFail,
				Evidence:   fmt.Sprintf("Quasar cSHAKE256 RoundDigest collision between %s and %s", prev, env.Key()),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		seen[d] = env.Key()
	}

	return CheckReceipt{
		ID:         "crypto.quasar_round_digest_isolation",
		Category:   "crypto",
		Verdict:    VerdictPass,
		Evidence:   fmt.Sprintf("all %d environments produce unique TupleHash256/cSHAKE256 Quasar RoundDigests", len(seen)),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func checkMLDSA65DeterminismAndDomainIsolation(envs []EnvSpec) CheckReceipt {
	start := time.Now()
	const (
		wantPubBytes = 1952 // FIPS 204 ML-DSA-65 public key size
		wantSigBytes = 3309 // FIPS 204 ML-DSA-65 signature size
	)
	if got := mldsa.GetPublicKeySize(mldsa.MLDSA65); got != wantPubBytes {
		return CheckReceipt{
			ID:         "crypto.mldsa65_determinism_and_domain_isolation",
			Category:   "crypto",
			Verdict:    VerdictFail,
			Evidence:   fmt.Sprintf("ML-DSA-65 pubkey size=%d, want %d", got, wantPubBytes),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	if got := mldsa.GetSignatureSize(mldsa.MLDSA65); got != wantSigBytes {
		return CheckReceipt{
			ID:         "crypto.mldsa65_determinism_and_domain_isolation",
			Category:   "crypto",
			Verdict:    VerdictFail,
			Evidence:   fmt.Sprintf("ML-DSA-65 sig size=%d, want %d", got, wantSigBytes),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	rng := newDeterministicReader("lux-conformance-mldsa65-v1")
	priv, err := mldsa.GenerateKey(rng, mldsa.MLDSA65)
	if err != nil {
		return CheckReceipt{
			ID:         "crypto.mldsa65_determinism_and_domain_isolation",
			Category:   "crypto",
			Verdict:    VerdictFail,
			Evidence:   fmt.Sprintf("ML-DSA-65 keygen failed: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}
	defer priv.Zeroize()

	pubBytes := priv.PublicKey.Bytes()
	pub, err := mldsa.PublicKeyFromBytes(pubBytes, mldsa.MLDSA65)
	if err != nil {
		return CheckReceipt{
			ID:         "crypto.mldsa65_determinism_and_domain_isolation",
			Category:   "crypto",
			Verdict:    VerdictFail,
			Evidence:   fmt.Sprintf("ML-DSA-65 PublicKeyFromBytes round-trip failed: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
		}
	}

	bh := fixedBlockHash(0x5A)
	crossRejections := 0
	for i, env := range envs {
		msg := SigningPreimage(env, 777, 2, bh)
		ctx := []byte(env.SigningDomainTag)

		sig1, err := priv.SignCtxDeterministic(msg, ctx)
		if err != nil {
			return CheckReceipt{
				ID:         "crypto.mldsa65_determinism_and_domain_isolation",
				Category:   "crypto",
				Verdict:    VerdictFail,
				Evidence:   fmt.Sprintf("ML-DSA-65 SignCtxDeterministic failed for %s: %v", env.Key(), err),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		sig2, err := priv.SignCtxDeterministic(msg, ctx)
		if err != nil || !bytes.Equal(sig1, sig2) {
			return CheckReceipt{
				ID:         "crypto.mldsa65_determinism_and_domain_isolation",
				Category:   "crypto",
				Verdict:    VerdictFail,
				Evidence:   fmt.Sprintf("ML-DSA-65 deterministic signing mismatch for %s", env.Key()),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		if len(sig1) != wantSigBytes {
			return CheckReceipt{
				ID:         "crypto.mldsa65_determinism_and_domain_isolation",
				Category:   "crypto",
				Verdict:    VerdictFail,
				Evidence:   fmt.Sprintf("ML-DSA-65 sig len=%d != %d for %s", len(sig1), wantSigBytes, env.Key()),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}
		if !pub.VerifySignatureCtx(msg, sig1, ctx) {
			return CheckReceipt{
				ID:         "crypto.mldsa65_determinism_and_domain_isolation",
				Category:   "crypto",
				Verdict:    VerdictFail,
				Evidence:   fmt.Sprintf("ML-DSA-65 valid signature rejected for %s", env.Key()),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}

		// Tampered signature MUST fail.
		badSig := append([]byte(nil), sig1...)
		badSig[len(badSig)-1] ^= 0x01
		if pub.VerifySignatureCtx(msg, badSig, ctx) {
			return CheckReceipt{
				ID:         "crypto.mldsa65_determinism_and_domain_isolation",
				Category:   "crypto",
				Verdict:    VerdictFail,
				Evidence:   fmt.Sprintf("ML-DSA-65 accepted 1-bit tampered signature for %s", env.Key()),
				DurationMs: time.Since(start).Milliseconds(),
			}
		}

		// Cross-domain verification under every other environment MUST fail.
		for j, other := range envs {
			if i == j {
				continue
			}
			if pub.VerifySignatureCtx(msg, sig1, []byte(other.SigningDomainTag)) {
				return CheckReceipt{
					ID:         "crypto.mldsa65_determinism_and_domain_isolation",
					Category:   "crypto",
					Verdict:    VerdictFail,
					Evidence:   fmt.Sprintf("CROSS-DOMAIN REPLAY: sig from %s verified under %s", env.Key(), other.Key()),
					DurationMs: time.Since(start).Milliseconds(),
				}
			}
			crossRejections++
		}
	}

	return CheckReceipt{
		ID:       "crypto.mldsa65_determinism_and_domain_isolation",
		Category: "crypto",
		Verdict:  VerdictPass,
		Evidence: fmt.Sprintf("FIPS 204 ML-DSA-65 (pk=%dB, sig=%dB): deterministic across %d envs; %d/%d cross-domain replays & tamper checks rejected",
			wantPubBytes, wantSigBytes, len(envs), crossRejections, crossRejections),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func checkRFC6962WeightedMerkleInvariants() CheckReceipt {
	start := time.Now()

	makeLeaf := func(idSeed byte, pkSeed byte, weight uint64) quasar.WeightedValidatorLeaf {
		var vid [32]byte
		vid[0] = idSeed
		vid[31] = ^idSeed
		pk := make([]byte, 32)
		for i := range pk {
			pk[i] = pkSeed + byte(i)
		}
		return quasar.WeightedValidatorLeaf{
			ValidatorID:    vid,
			PublicKey:      pk,
			VotingWeight:   weight,
			ParameterSetID: uint8(config.SigSchemeMLDSA65),
			KeyVersion:     1,
		}
	}

	l1 := makeLeaf(0x03, 0x11, 100)
	l2 := makeLeaf(0x01, 0x22, 200)
	l3 := makeLeaf(0x02, 0x33, 300)

	// 1. Canonical sort invariance: shuffled order MUST produce byte-identical root.
	setA, err := quasar.BuildWeightedValidatorSet(7, []quasar.WeightedValidatorLeaf{l1, l2, l3})
	if err != nil {
		return CheckReceipt{
			ID: "crypto.rfc6962_weighted_merkle", Category: "crypto", Verdict: VerdictFail,
			Evidence: fmt.Sprintf("BuildWeightedValidatorSet(A) failed: %v", err), DurationMs: time.Since(start).Milliseconds(),
		}
	}
	setB, err := quasar.BuildWeightedValidatorSet(7, []quasar.WeightedValidatorLeaf{l3, l1, l2})
	if err != nil || setA.Root() != setB.Root() {
		return CheckReceipt{
			ID: "crypto.rfc6962_weighted_merkle", Category: "crypto", Verdict: VerdictFail,
			Evidence: "weighted Merkle root depended on input ordering", DurationMs: time.Since(start).Milliseconds(),
		}
	}

	// 2. Odd-leaf promotion vs padded 4th leaf (CVE-2012-2459 defense + QUASAR-C5 count binding).
	l4 := makeLeaf(0x04, 0x44, 300)
	set4, err := quasar.BuildWeightedValidatorSet(7, []quasar.WeightedValidatorLeaf{l1, l2, l3, l4})
	if err != nil || set4.Root() == setA.Root() {
		return CheckReceipt{
			ID: "crypto.rfc6962_weighted_merkle", Category: "crypto", Verdict: VerdictFail,
			Evidence: "3-leaf and 4-leaf validator sets collided in root", DurationMs: time.Since(start).Milliseconds(),
		}
	}

	// 3. Epoch separation: same leaves in epoch 8 MUST change root.
	setEpoch8, err := quasar.BuildWeightedValidatorSet(8, []quasar.WeightedValidatorLeaf{l1, l2, l3})
	if err != nil || setEpoch8.Root() == setA.Root() {
		return CheckReceipt{
			ID: "crypto.rfc6962_weighted_merkle", Category: "crypto", Verdict: VerdictFail,
			Evidence: "epoch change did not change weighted Merkle root", DurationMs: time.Since(start).Milliseconds(),
		}
	}

	// 4. Inclusion proof verification + tamper rejection for every leaf.
	leaves := setA.Leaves()
	for i, lf := range leaves {
		proof, err := setA.InclusionProof(i)
		if err != nil || !quasar.VerifyWeightedInclusion(setA.Root(), 7, lf, proof) {
			return CheckReceipt{
				ID: "crypto.rfc6962_weighted_merkle", Category: "crypto", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("valid inclusion proof failed for leaf %d: %v", i, err), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		// Tampered voting weight MUST fail.
		tampered := lf
		tampered.VotingWeight++
		if quasar.VerifyWeightedInclusion(setA.Root(), 7, tampered, proof) {
			return CheckReceipt{
				ID: "crypto.rfc6962_weighted_merkle", Category: "crypto", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("inclusion proof accepted tampered weight on leaf %d", i), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		// Relabeled LeafCount (QUASAR-C5) MUST fail.
		malleated := *proof
		malleated.LeafCount = 4
		if quasar.VerifyWeightedInclusion(setA.Root(), 7, lf, &malleated) {
			return CheckReceipt{
				ID: "crypto.rfc6962_weighted_merkle", Category: "crypto", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("inclusion proof accepted malleated LeafCount on leaf %d", i), DurationMs: time.Since(start).Milliseconds(),
			}
		}
	}

	// 5. Fail-closed construction guards: duplicate ID, duplicate key, zero weight.
	if _, err := quasar.BuildWeightedValidatorSet(7, []quasar.WeightedValidatorLeaf{l1, l1}); !errors.Is(err, quasar.ErrWVSetDuplicateID) {
		return CheckReceipt{
			ID: "crypto.rfc6962_weighted_merkle", Category: "crypto", Verdict: VerdictFail,
			Evidence: fmt.Sprintf("duplicate ValidatorID not rejected: %v", err), DurationMs: time.Since(start).Milliseconds(),
		}
	}
	dupKey := makeLeaf(0x09, 0x11, 50)
	if _, err := quasar.BuildWeightedValidatorSet(7, []quasar.WeightedValidatorLeaf{l1, dupKey}); !errors.Is(err, quasar.ErrWVSetDuplicateKey) {
		return CheckReceipt{
			ID: "crypto.rfc6962_weighted_merkle", Category: "crypto", Verdict: VerdictFail,
			Evidence: fmt.Sprintf("duplicate PublicKey not rejected: %v", err), DurationMs: time.Since(start).Milliseconds(),
		}
	}
	zeroWeight := makeLeaf(0x08, 0x88, 0)
	if _, err := quasar.BuildWeightedValidatorSet(7, []quasar.WeightedValidatorLeaf{l1, zeroWeight}); !errors.Is(err, quasar.ErrWVSetZeroWeight) {
		return CheckReceipt{
			ID: "crypto.rfc6962_weighted_merkle", Category: "crypto", Verdict: VerdictFail,
			Evidence: fmt.Sprintf("zero VotingWeight not rejected: %v", err), DurationMs: time.Since(start).Milliseconds(),
		}
	}

	root := setA.Root()
	return CheckReceipt{
		ID:       "crypto.rfc6962_weighted_merkle",
		Category: "crypto",
		Verdict:  VerdictPass,
		Evidence: fmt.Sprintf("RFC-6962 weighted Merkle (root=0x%s...): order-invariant, odd-promotion safe, epoch/count bound, dup-ID/dup-key/zero-weight fail-closed",
			hex.EncodeToString(root[:8])),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

// hanzoReceipt mirrors hanzoai/node/attestor/receipt.go (hanzo-receipt-v1).
type hanzoReceipt struct {
	Version       uint32
	ReceiptID     string
	NodeID        string
	PublicKeyB64  string
	Network       string
	WorkloadID    string
	Model         string
	InputTokens   uint64
	OutputTokens  uint64
	ComputeMs     uint64
	IssuedAtUnix  int64
	Nonce         string
	PayloadSHA256 string
	SignatureB64  string
}

func (r *hanzoReceipt) preimage() string {
	return "hanzo-receipt-v" + strconv.FormatUint(uint64(r.Version), 10) + "\n" + r.NodeID + "\n" + r.Network + "\n" +
		r.WorkloadID + "\n" + r.Model + "\n" + strconv.FormatUint(r.InputTokens, 10) + "\n" +
		strconv.FormatUint(r.OutputTokens, 10) + "\n" + strconv.FormatUint(r.ComputeMs, 10) + "\n" +
		strconv.FormatInt(r.IssuedAtUnix, 10) + "\n" + r.Nonce
}

func (r *hanzoReceipt) verify(expectedNetwork string) error {
	if r.Version != 1 {
		return fmt.Errorf("unsupported version %d", r.Version)
	}
	if r.Network != expectedNetwork {
		return fmt.Errorf("network mismatch: got %q, want %q", r.Network, expectedNetwork)
	}
	pub, err := base64.StdEncoding.DecodeString(r.PublicKeyB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("bad public key")
	}
	pkHash := sha256.Sum256(pub)
	if "node-"+hex.EncodeToString(pkHash[:8]) != r.NodeID {
		return errors.New("node id mismatch")
	}
	sum := sha256.Sum256([]byte(r.preimage()))
	if hex.EncodeToString(sum[:]) != r.PayloadSHA256 {
		return errors.New("payload digest mismatch")
	}
	if "rcpt-"+r.PayloadSHA256[:16] != r.ReceiptID {
		return errors.New("receipt id mismatch")
	}
	sig, err := base64.StdEncoding.DecodeString(r.SignatureB64)
	if err != nil || !ed25519.Verify(pub, []byte(r.PayloadSHA256), sig) {
		return errors.New("invalid Ed25519 signature")
	}
	return nil
}

func checkHanzoReceiptEnvelopeDeterminism(envs []EnvSpec) CheckReceipt {
	start := time.Now()
	seed := sha256.Sum256([]byte("lux-conformance-hanzo-receipt-v1"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	pkHash := sha256.Sum256(pub)
	nodeID := "node-" + hex.EncodeToString(pkHash[:8])

	crossRejections := 0
	for i, env := range envs {
		r := &hanzoReceipt{
			Version:      1,
			NodeID:       nodeID,
			PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
			Network:      env.Key(),
			WorkloadID:   "wl-conformance-001",
			Model:        "zen-7",
			InputTokens:  128,
			OutputTokens: 256,
			ComputeMs:    42,
			IssuedAtUnix: 1765700000,
			Nonce:        "nonce-0001",
		}
		sum := sha256.Sum256([]byte(r.preimage()))
		r.PayloadSHA256 = hex.EncodeToString(sum[:])
		r.ReceiptID = "rcpt-" + r.PayloadSHA256[:16]
		r.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(r.PayloadSHA256)))

		if err := r.verify(env.Key()); err != nil {
			return CheckReceipt{
				ID: "crypto.hanzo_receipt_v1_envelope", Category: "crypto", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("valid receipt failed verify for %s: %v", env.Key(), err), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		// Replay across every other environment MUST fail.
		for j, other := range envs {
			if i == j {
				continue
			}
			if err := r.verify(other.Key()); err == nil {
				return CheckReceipt{
					ID: "crypto.hanzo_receipt_v1_envelope", Category: "crypto", Verdict: VerdictFail,
					Evidence: fmt.Sprintf("receipt replay accepted from %s on %s", env.Key(), other.Key()), DurationMs: time.Since(start).Milliseconds(),
				}
			}
			crossRejections++
		}
	}

	return CheckReceipt{
		ID:         "crypto.hanzo_receipt_v1_envelope",
		Category:   "crypto",
		Verdict:    VerdictPass,
		Evidence:   fmt.Sprintf("hanzo-receipt-v1 Ed25519 verified across %d envs; %d/%d cross-network replays rejected", len(envs), crossRejections, crossRejections),
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func checkVoteGuardAntiEquivocationNonRegression(envs []EnvSpec) CheckReceipt {
	start := time.Now()
	tmpDir, err := os.MkdirTemp("", "lux-conformance-voteguard-*")
	if err != nil {
		return CheckReceipt{
			ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
			Evidence: fmt.Sprintf("create temp dir: %v", err), DurationMs: time.Since(start).Milliseconds(),
		}
	}
	defer os.RemoveAll(tmpDir)

	// Verify per-environment isolated vote-guard files (<dir>/network-<N>/<chain>/vote-guard)
	// and durable non-regression invariants across crash/reopen.
	for idx, env := range envs {
		dir := filepath.Join(tmpDir, fmt.Sprintf("network-%d", env.NetworkID), fmt.Sprintf("chain-%d", env.EVMChainID))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return CheckReceipt{
				ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("mkdir %s: %v", env.Key(), err), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		vgPath := filepath.Join(dir, "vote-guard")
		vg, err := chain.OpenVoteGuard(vgPath)
		if err != nil {
			return CheckReceipt{
				ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("OpenVoteGuard fresh failed for %s: %v", env.Key(), err), DurationMs: time.Since(start).Milliseconds(),
			}
		}

		blockA := ids.ID(fixedBlockHash(byte(0x10 + idx)))
		blockB := ids.ID(fixedBlockHash(byte(0x80 + idx)))
		bindings := map[chain.SlotKey]ids.ID{
			{Height: 100}: blockA,
		}
		if err := vg.Persist(bindings, 99); err != nil {
			return CheckReceipt{
				ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("Persist failed for %s: %v", env.Key(), err), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		// Attempt to regress finalizedThrough floor from 99 -> 50 MUST NOT regress.
		if err := vg.Persist(bindings, 50); err != nil {
			return CheckReceipt{
				ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("Persist(lower floor) failed for %s: %v", env.Key(), err), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		_ = vg.Close()

		// Reopen (simulated crash/restart): binding and monotonic floor MUST survive.
		vg2, err := chain.OpenVoteGuard(vgPath)
		if err != nil {
			return CheckReceipt{
				ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("OpenVoteGuard reopen failed for %s: %v", env.Key(), err), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		if gotFloor := vg2.FinalizedThrough(); gotFloor != 99 {
			return CheckReceipt{
				ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("floor regressed for %s: got %d, want 99", env.Key(), gotFloor), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		snap := vg2.Snapshot()
		if committed, ok := snap[chain.SlotKey{Height: 100}]; !ok || committed != blockA || committed == blockB {
			return CheckReceipt{
				ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("height 100 vote binding lost across restart for %s", env.Key()), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		_ = vg2.Close()

		// Corrupt 1 bit on disk: OpenVoteGuard MUST fail closed (never boot with empty memory).
		raw, err := os.ReadFile(vgPath)
		if err != nil {
			return CheckReceipt{
				ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("read vote-guard failed for %s: %v", env.Key(), err), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		raw[len(raw)-1] ^= 0x01
		if err := os.WriteFile(vgPath, raw, 0o600); err != nil {
			return CheckReceipt{
				ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("write corrupt vote-guard failed for %s: %v", env.Key(), err), DurationMs: time.Since(start).Milliseconds(),
			}
		}
		if _, err := chain.OpenVoteGuard(vgPath); err == nil {
			return CheckReceipt{
				ID: "crypto.vote_guard_anti_equivocation", Category: "anti-equivocation", Verdict: VerdictFail,
				Evidence: fmt.Sprintf("FAIL-OPEN BUG: corrupt vote-guard accepted for %s", env.Key()), DurationMs: time.Since(start).Milliseconds(),
			}
		}
	}

	return CheckReceipt{
		ID:         "crypto.vote_guard_anti_equivocation",
		Category:   "anti-equivocation",
		Verdict:    VerdictPass,
		Evidence:   fmt.Sprintf("vote-guard (LUXVGUARD v2) verified across all %d isolated network/chain dirs: crash-safe binding, monotonic finalizedThrough floor (99 !-> 50), CRC fail-closed on 1-bit tamper", len(envs)),
		DurationMs: time.Since(start).Milliseconds(),
	}
}
