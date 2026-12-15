// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/luxfi/genesis/configs"
	"golang.org/x/crypto/sha3"
)

// Verdict is the honest 4-state outcome reported for every cell and check.
// A harness MUST NEVER report PASS without execution receipts backing the claim.
type Verdict string

const (
	VerdictPass           Verdict = "PASS"
	VerdictFail           Verdict = "FAIL"
	VerdictNotImplemented Verdict = "NOT_IMPLEMENTED"
	VerdictUnavailable    Verdict = "UNAVAILABLE"
)

// ClientKind names one of the three independent node implementations in the
// 27-cell cross-client conformance matrix.
type ClientKind string

const (
	ClientLuxd   ClientKind = "luxd"   // Go reference implementation
	ClientHanzod ClientKind = "hanzod" // Rust implementation
	ClientZood   ClientKind = "zood"   // C++ implementation
)

// ClientMeta describes a client row in the 27-cell matrix.
type ClientMeta struct {
	Kind     ClientKind `json:"client"`
	Language string     `json:"language"`
}

// CanonicalClients lists the 3 clients in stable report order.
func CanonicalClients() []ClientMeta {
	return []ClientMeta{
		{Kind: ClientLuxd, Language: "Go"},
		{Kind: ClientHanzod, Language: "Rust"},
		{Kind: ClientZood, Language: "C++"},
	}
}

// NetworkFamily names one of the three blockchain families in the 9-environment
// canonical registry.
type NetworkFamily string

const (
	FamilyLux   NetworkFamily = "lux"
	FamilyHanzo NetworkFamily = "hanzo"
	FamilyZoo   NetworkFamily = "zoo"
)

// Environment names one of the three deployment tiers per family.
type Environment string

const (
	EnvMainnet Environment = "mainnet"
	EnvTestnet Environment = "testnet"
	EnvDevnet  Environment = "devnet"
)

// EnvSpec defines one cell of the canonical 9-environment registry.
//
// Primary Lux networks use P-Chain network IDs {1, 2, 3}. Sovereign L1 families
// (Hanzo and Zoo) use network_id == evm_chain_id for sovereign P2P isolation
// while also recording their Lux PrimaryAnchorNetworkID ({1, 2, 3}) for LP-018
// EVM chain ID lookup and anchored L2 compatibility auditing.
type EnvSpec struct {
	Family                 NetworkFamily `json:"network_family"`
	Environment            Environment   `json:"environment"`
	NetworkID              uint32        `json:"network_id"`
	PrimaryAnchorNetworkID uint32        `json:"primary_anchor_network_id"`
	EVMChainID             uint64        `json:"evm_chain_id"`
	SigningDomainTag       string        `json:"signing_domain_tag"`
	SigningDomainHash      string        `json:"signing_domain_hash"`
	DefaultRPCPath         string        `json:"default_rpc_path"`
	ExpectedGenesisBlock0  string        `json:"expected_genesis_block0,omitempty"`
	ExpectedGenesisRoot    string        `json:"expected_genesis_state_root,omitempty"`
}

// Key returns the canonical "<family>/<env>" key.
func (e EnvSpec) Key() string {
	return string(e.Family) + "/" + string(e.Environment)
}

// CellKey returns the canonical "<client>/<family>/<env>" key used in --rpc-map
// and machine-readable receipts.
func CellKey(client ClientKind, family NetworkFamily, env Environment) string {
	return string(client) + "/" + string(family) + "/" + string(env)
}

// DomainTag derives the canonical domain-separation tag for an environment.
func DomainTag(family NetworkFamily, env Environment, networkID uint32, evmChainID uint64) string {
	return fmt.Sprintf("%s:%s:net=%d:chain=%d:v1",
		strings.ToUpper(string(family)), string(env), networkID, evmChainID)
}

// Keccak256Hex returns the lowercase 0x-prefixed Keccak-256 digest of data.
func Keccak256Hex(data []byte) string {
	h := sha3.NewLegacyKeccak256()
	h.Write(data)
	return "0x" + hex.EncodeToString(h.Sum(nil))
}

// CanonicalEnvironments returns the 9 canonical environments across
// {lux, hanzo, zoo} x {mainnet, testnet, devnet}, anchored to LP-018
// (github.com/luxfi/genesis/configs) and sovereign L1 network-ID isolation.
func CanonicalEnvironments() []EnvSpec {
	raw := []EnvSpec{
		// Lux primary network (P-Chain networkID in {1,2,3}, C-Chain EVM IDs per LP-018)
		{
			Family:                 FamilyLux,
			Environment:            EnvMainnet,
			NetworkID:              configs.MainnetID,
			PrimaryAnchorNetworkID: configs.MainnetID,
			EVMChainID:             configs.MainnetChainID,
			DefaultRPCPath:         "/v1/bc/C/rpc",
		},
		{
			Family:                 FamilyLux,
			Environment:            EnvTestnet,
			NetworkID:              configs.TestnetID,
			PrimaryAnchorNetworkID: configs.TestnetID,
			EVMChainID:             configs.TestnetChainID,
			DefaultRPCPath:         "/v1/bc/C/rpc",
		},
		{
			Family:                 FamilyLux,
			Environment:            EnvDevnet,
			NetworkID:              configs.DevnetID,
			PrimaryAnchorNetworkID: configs.DevnetID,
			EVMChainID:             configs.DevnetChainID,
			DefaultRPCPath:         "/v1/bc/C/rpc",
		},
		// Hanzo sovereign L1 (networkID == evmChainID)
		{
			Family:                 FamilyHanzo,
			Environment:            EnvMainnet,
			NetworkID:              36963,
			PrimaryAnchorNetworkID: configs.MainnetID,
			EVMChainID:             36963,
			DefaultRPCPath:         "/v1/chain/hanzo/rpc",
		},
		{
			Family:                 FamilyHanzo,
			Environment:            EnvTestnet,
			NetworkID:              36962,
			PrimaryAnchorNetworkID: configs.TestnetID,
			EVMChainID:             36962,
			DefaultRPCPath:         "/v1/chain/hanzo/rpc",
		},
		{
			Family:                 FamilyHanzo,
			Environment:            EnvDevnet,
			NetworkID:              36964,
			PrimaryAnchorNetworkID: configs.DevnetID,
			EVMChainID:             36964,
			DefaultRPCPath:         "/v1/chain/hanzo/rpc",
		},
		// Zoo sovereign L1 (networkID == evmChainID; genesis anchors from zooai/node/test/accept.py)
		{
			Family:                 FamilyZoo,
			Environment:            EnvMainnet,
			NetworkID:              200200,
			PrimaryAnchorNetworkID: configs.MainnetID,
			EVMChainID:             200200,
			DefaultRPCPath:         "/v1/chain/zoo/rpc",
			ExpectedGenesisBlock0:  "0x597bd8d7d122aa8c8995b724830ecad4a5820ebe89edf95bd592bf488f3a007a",
			ExpectedGenesisRoot:    "0xd5d9f1257354fef7b5d6b824e039462cb953e602a9588242133eecbd6be4581c",
		},
		{
			Family:                 FamilyZoo,
			Environment:            EnvTestnet,
			NetworkID:              200201,
			PrimaryAnchorNetworkID: configs.TestnetID,
			EVMChainID:             200201,
			DefaultRPCPath:         "/v1/chain/zoo/rpc",
			ExpectedGenesisBlock0:  "0x0652fb2fde1460544a5893e5eba5095ff566861cbc87fcb1c73be2b81d6d1979",
		},
		{
			Family:                 FamilyZoo,
			Environment:            EnvDevnet,
			NetworkID:              200202,
			PrimaryAnchorNetworkID: configs.DevnetID,
			EVMChainID:             200202,
			DefaultRPCPath:         "/v1/chain/zoo/rpc",
		},
	}
	for i := range raw {
		raw[i].SigningDomainTag = DomainTag(raw[i].Family, raw[i].Environment, raw[i].NetworkID, raw[i].EVMChainID)
		raw[i].SigningDomainHash = Keccak256Hex([]byte(raw[i].SigningDomainTag))
	}
	return raw
}

// RegistryReport captures the machine-readable result of verifying the
// 9-environment canonical registry and signing-domain isolation.
type RegistryReport struct {
	Verdict          Verdict   `json:"verdict"`
	EnvironmentCount int       `json:"environment_count"`
	Environments     []EnvSpec `json:"environments"`
	Collisions       []string  `json:"collisions,omitempty"`
	LP018Mismatches  []string  `json:"lp018_mismatches,omitempty"`
	PolicyViolations []string  `json:"policy_violations,omitempty"`
	CrossDomainPairs int       `json:"cross_domain_pairs_checked"`
}

// VerifyRegistry asserts that all 9 environments are present, aligned with
// LP-018 (github.com/luxfi/genesis/configs), and collision-free across
// (network_family, environment), network_id, evm_chain_id, signing_domain_tag,
// and Keccak-256 signing_domain_hash.
func VerifyRegistry(envs []EnvSpec) RegistryReport {
	rep := RegistryReport{
		Verdict:          VerdictPass,
		EnvironmentCount: len(envs),
		Environments:     append([]EnvSpec(nil), envs...),
	}

	seenTuple := make(map[string]int, len(envs))
	seenNetID := make(map[uint32]string, len(envs))
	seenChainID := make(map[uint64]string, len(envs))
	seenTag := make(map[string]string, len(envs))
	seenHash := make(map[string]string, len(envs))

	expectedTuples := map[string]bool{}
	for _, fam := range []NetworkFamily{FamilyLux, FamilyHanzo, FamilyZoo} {
		for _, env := range []Environment{EnvMainnet, EnvTestnet, EnvDevnet} {
			expectedTuples[string(fam)+"/"+string(env)] = false
		}
	}

	for i, e := range envs {
		key := e.Key()
		if _, ok := expectedTuples[key]; !ok {
			rep.PolicyViolations = append(rep.PolicyViolations,
				fmt.Sprintf("unexpected environment tuple %q", key))
		} else {
			expectedTuples[key] = true
		}

		if prev, dup := seenTuple[key]; dup {
			rep.Collisions = append(rep.Collisions,
				fmt.Sprintf("duplicate tuple %q at indices %d and %d", key, prev, i))
		}
		seenTuple[key] = i

		if e.NetworkID == 0 {
			rep.PolicyViolations = append(rep.PolicyViolations,
				fmt.Sprintf("%s has zero network_id", key))
		}
		if prev, dup := seenNetID[e.NetworkID]; dup {
			rep.Collisions = append(rep.Collisions,
				fmt.Sprintf("network_id collision %d between %s and %s", e.NetworkID, prev, key))
		}
		seenNetID[e.NetworkID] = key

		if e.EVMChainID == 0 {
			rep.PolicyViolations = append(rep.PolicyViolations,
				fmt.Sprintf("%s has zero evm_chain_id", key))
		}
		if prev, dup := seenChainID[e.EVMChainID]; dup {
			rep.Collisions = append(rep.Collisions,
				fmt.Sprintf("evm_chain_id collision %d between %s and %s", e.EVMChainID, prev, key))
		}
		seenChainID[e.EVMChainID] = key

		if e.SigningDomainTag == "" {
			rep.PolicyViolations = append(rep.PolicyViolations,
				fmt.Sprintf("%s has empty signing_domain_tag", key))
		}
		if prev, dup := seenTag[e.SigningDomainTag]; dup {
			rep.Collisions = append(rep.Collisions,
				fmt.Sprintf("signing_domain_tag collision %q between %s and %s", e.SigningDomainTag, prev, key))
		}
		seenTag[e.SigningDomainTag] = key

		digest := Keccak256Hex([]byte(e.SigningDomainTag))
		if e.SigningDomainHash != "" && e.SigningDomainHash != digest {
			rep.PolicyViolations = append(rep.PolicyViolations,
				fmt.Sprintf("%s signing_domain_hash mismatch: got %s, want %s", key, e.SigningDomainHash, digest))
		}
		if prev, dup := seenHash[digest]; dup {
			rep.Collisions = append(rep.Collisions,
				fmt.Sprintf("signing_domain_hash collision %s between %s and %s", digest, prev, key))
		}
		seenHash[digest] = key

		// Cross-check LP-018 canonical EVM chainID map from luxfi/genesis/configs.
		lpFam, ok := configs.ParseNetworkFamily(string(e.Family))
		if !ok {
			rep.LP018Mismatches = append(rep.LP018Mismatches,
				fmt.Sprintf("%s family %q unknown to luxfi/genesis/configs", key, e.Family))
		} else if wantChain, ok := configs.EVMChainID(lpFam, e.PrimaryAnchorNetworkID); !ok || wantChain != e.EVMChainID {
			rep.LP018Mismatches = append(rep.LP018Mismatches,
				fmt.Sprintf("%s evm_chain_id=%d disagrees with LP-018 configs.EVMChainID(%s, %d)=%d (ok=%v)",
					key, e.EVMChainID, lpFam, e.PrimaryAnchorNetworkID, wantChain, ok))
		}

		// Primary vs sovereign L1 networkID policy check.
		switch e.Family {
		case FamilyLux:
			if e.NetworkID != e.PrimaryAnchorNetworkID {
				rep.PolicyViolations = append(rep.PolicyViolations,
					fmt.Sprintf("%s primary network_id=%d must match primary anchor %d",
						key, e.NetworkID, e.PrimaryAnchorNetworkID))
			}
		case FamilyHanzo, FamilyZoo:
			if uint64(e.NetworkID) != e.EVMChainID {
				rep.PolicyViolations = append(rep.PolicyViolations,
					fmt.Sprintf("%s sovereign L1 network_id=%d must equal evm_chain_id=%d",
						key, e.NetworkID, e.EVMChainID))
			}
		}
	}

	for tuple, seen := range expectedTuples {
		if !seen {
			rep.PolicyViolations = append(rep.PolicyViolations,
				fmt.Sprintf("missing canonical environment %q", tuple))
		}
	}

	// Exhaustive pairwise signing-domain isolation check (9*8 = 72 ordered pairs).
	for i := range envs {
		for j := range envs {
			if i == j {
				continue
			}
			rep.CrossDomainPairs++
			pi := SigningPreimage(envs[i], 1, 0, fixedBlockHash(1))
			pj := SigningPreimage(envs[j], 1, 0, fixedBlockHash(1))
			if Keccak256Hex(pi) == Keccak256Hex(pj) {
				rep.Collisions = append(rep.Collisions,
					fmt.Sprintf("signing preimage digest collision between %s and %s", envs[i].Key(), envs[j].Key()))
			}
		}
	}

	if len(rep.Collisions) > 0 || len(rep.LP018Mismatches) > 0 || len(rep.PolicyViolations) > 0 || len(envs) != 9 {
		rep.Verdict = VerdictFail
	}
	return rep
}

func fixedBlockHash(seed byte) [32]byte {
	var h [32]byte
	for i := range h {
		h[i] = seed + byte(i)
	}
	return h
}
