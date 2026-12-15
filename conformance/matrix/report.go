// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const ReceiptSchemaVersion = "lux.conformance.matrix.v1"

// MatrixSummary holds exact counts across the 27-cell client matrix.
type MatrixSummary struct {
	TotalCells     int `json:"total_cells"`
	Pass           int `json:"pass"`
	Fail           int `json:"fail"`
	NotImplemented int `json:"not_implemented"`
	Unavailable    int `json:"unavailable"`
}

// ConformanceReceipt is the canonical machine-readable output emitted by the
// unified 27-cell cross-client conformance & mixed-client interop harness.
type ConformanceReceipt struct {
	SchemaVersion string                   `json:"schema_version"`
	GeneratedAt   string                   `json:"generated_at_utc"`
	HostOS        string                   `json:"host_os"`
	HostArch      string                   `json:"host_arch"`
	GoVersion     string                   `json:"go_version"`
	Summary       MatrixSummary            `json:"summary"`
	Registry      RegistryReport           `json:"registry"`
	Crypto        CryptoReport             `json:"crypto"`
	Binaries      []BinaryProbe            `json:"binaries"`
	Matrix        []CellResult             `json:"matrix"`
	ParityGroups  []CrossClientParityGroup `json:"parity_groups,omitempty"`
	Interop       InteropReport            `json:"interop"`
}

// SummarizeMatrix computes honest cell counts across the 27-cell matrix.
func SummarizeMatrix(cells []CellResult) MatrixSummary {
	s := MatrixSummary{TotalCells: len(cells)}
	for _, c := range cells {
		switch c.Verdict {
		case VerdictPass:
			s.Pass++
		case VerdictFail:
			s.Fail++
		case VerdictNotImplemented:
			s.NotImplemented++
		case VerdictUnavailable:
			s.Unavailable++
		}
	}
	return s
}

// BuildReceipt runs all verification suites and constructs a complete receipt.
func BuildReceipt(opts ProbeOptions, hooks InteropHooks) ConformanceReceipt {
	envs := CanonicalEnvironments()
	reg := VerifyRegistry(envs)
	cryptoRep := RunCryptoSuite(envs)
	bins, cells, parity := ProbeMatrix(envs, opts)
	interopRep := RunInteropQualification(envs, parity, hooks)

	return ConformanceReceipt{
		SchemaVersion: ReceiptSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		HostOS:        runtime.GOOS,
		HostArch:      runtime.GOARCH,
		GoVersion:     runtime.Version(),
		Summary:       SummarizeMatrix(cells),
		Registry:      reg,
		Crypto:        cryptoRep,
		Binaries:      bins,
		Matrix:        cells,
		ParityGroups:  parity,
		Interop:       interopRep,
	}
}

// HasHardFailure reports whether any invariant, binary crash, or live RPC
// mismatch failed. NOT_IMPLEMENTED and UNAVAILABLE are honest non-pass states
// and are NOT counted as hard failures unless --require-all-pass is requested.
func (r ConformanceReceipt) HasHardFailure() bool {
	if r.Registry.Verdict == VerdictFail || r.Crypto.Verdict == VerdictFail || r.Interop.Verdict == VerdictFail {
		return true
	}
	return r.Summary.Fail > 0
}

// MarshalCanonicalJSON encodes the receipt with stable 2-space indentation.
func (r ConformanceReceipt) MarshalCanonicalJSON() ([]byte, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// RenderMarkdown renders the receipt as a clean, Factory/GitHub-ready Markdown
// report covering the 9-environment registry, 27-cell matrix, crypto invariants,
// and mixed-client qualification protocols.
func (r ConformanceReceipt) RenderMarkdown() string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Unified 27-Cell Cross-Client Conformance Receipt\n\n")
	fmt.Fprintf(&b, "- **Schema:** `%s`\n", r.SchemaVersion)
	fmt.Fprintf(&b, "- **Generated (UTC):** `%s`\n", r.GeneratedAt)
	fmt.Fprintf(&b, "- **Platform:** `%s/%s` (`%s`)\n\n", r.HostOS, r.HostArch, r.GoVersion)

	fmt.Fprintf(&b, "## Executive Summary\n\n")
	fmt.Fprintf(&b, "| Suite | Verdict | Details |\n")
	fmt.Fprintf(&b, "| --- | --- | --- |\n")
	fmt.Fprintf(&b, "| 9-Environment Registry & Domain Isolation | **%s** | %d envs, %d cross-domain pairs, %d collisions |\n",
		r.Registry.Verdict, r.Registry.EnvironmentCount, r.Registry.CrossDomainPairs, len(r.Registry.Collisions))
	fmt.Fprintf(&b, "| Crypto, Envelope & Anti-Equivocation | **%s** | %d checks executed |\n",
		r.Crypto.Verdict, len(r.Crypto.Checks))
	fmt.Fprintf(&b, "| 27-Cell Client Matrix | **PASS=%d / FAIL=%d / NOT_IMPLEMENTED=%d / UNAVAILABLE=%d** | %d cells probed |\n",
		r.Summary.Pass, r.Summary.Fail, r.Summary.NotImplemented, r.Summary.Unavailable, r.Summary.TotalCells)
	fmt.Fprintf(&b, "| Mixed-Client Consensus & Migration Qualification | **%s** | %d protocols executed |\n\n",
		r.Interop.Verdict, len(r.Interop.Protocols))

	fmt.Fprintf(&b, "## Canonical 9-Environment Registry\n\n")
	fmt.Fprintf(&b, "| Family | Env | Network ID | Primary Anchor | EVM Chain ID | Signing Domain Tag | Domain Hash (Keccak-256) |\n")
	fmt.Fprintf(&b, "| --- | --- | ---: | ---: | ---: | --- | --- |\n")
	for _, e := range r.Registry.Environments {
		fmt.Fprintf(&b, "| `%s` | `%s` | `%d` | `%d` | `%d` | `%s` | `%s` |\n",
			e.Family, e.Environment, e.NetworkID, e.PrimaryAnchorNetworkID, e.EVMChainID,
			e.SigningDomainTag, shortHex(e.SigningDomainHash))
	}
	fmt.Fprintf(&b, "\n")

	fmt.Fprintf(&b, "## Probed Client Binaries\n\n")
	fmt.Fprintf(&b, "| Client | Language | Status | Arch | Version | Notes |\n")
	fmt.Fprintf(&b, "| --- | --- | --- | --- | --- | --- |\n")
	for _, bp := range r.Binaries {
		note := bp.Error
		if note == "" && bp.Status == BinaryFound {
			note = bp.DisplayPath
		}
		fmt.Fprintf(&b, "| `%s` | %s | **%s** | `%s` | `%s` | %s |\n",
			bp.Client, bp.Language, bp.Status, nonEmpty(bp.Arch, "-"), nonEmpty(bp.Version, "-"), escapePipes(nonEmpty(note, "-")))
	}
	fmt.Fprintf(&b, "\n")

	fmt.Fprintf(&b, "## 27-Cell Cross-Client Matrix\n\n")
	fmt.Fprintf(&b, "| Cell (`client/family/env`) | Lang | Net ID | Chain ID | Binary | CLI | RPC | Parity | Verdict | Evidence / Reason |\n")
	fmt.Fprintf(&b, "| --- | --- | ---: | ---: | --- | --- | --- | --- | --- | --- |\n")
	for _, c := range r.Matrix {
		fmt.Fprintf(&b, "| `%s` | %s | `%d` | `%d` | %s | %s | %s | %s | **%s** | %s |\n",
			c.CellKey, c.Language, c.ExpectedNetworkID, c.ExpectedChainID,
			c.BinaryStatus, c.CLISupport, c.RPC.Status, c.CrossClientParity,
			c.Verdict, escapePipes(c.Reason))
	}
	fmt.Fprintf(&b, "\n")

	if len(r.ParityGroups) > 0 {
		fmt.Fprintf(&b, "## Live Cross-Client Parity Groups\n\n")
		fmt.Fprintf(&b, "| Environment | Live Clients | Common Height | Block0 Hash | Block0 StateRoot | Common Block | Verdict |\n")
		fmt.Fprintf(&b, "| --- | --- | ---: | --- | --- | --- | --- |\n")
		for _, g := range r.ParityGroups {
			clients := make([]string, len(g.LiveClients))
			for i, cl := range g.LiveClients {
				clients[i] = string(cl)
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | %d | %v | %v | %v | **%s** |\n",
				g.EnvironmentKey, strings.Join(clients, ","), g.CommonHeight,
				g.Block0HashAgree, g.Block0RootAgree, g.CommonBlockAgree, g.Verdict)
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "## Cryptographic, Envelope & Anti-Equivocation Invariants\n\n")
	fmt.Fprintf(&b, "| Check ID | Category | Verdict | Duration (ms) | Evidence |\n")
	fmt.Fprintf(&b, "| --- | --- | --- | ---: | --- |\n")
	for _, ck := range r.Crypto.Checks {
		fmt.Fprintf(&b, "| `%s` | `%s` | **%s** | %d | %s |\n",
			ck.ID, ck.Category, ck.Verdict, ck.DurationMs, escapePipes(ck.Evidence))
	}
	fmt.Fprintf(&b, "\n")

	fmt.Fprintf(&b, "## Mixed-Client Consensus & Migration Qualification Protocols\n\n")
	fmt.Fprintf(&b, "| Protocol | Mode | Verdict | Duration (ms) | Summary |\n")
	fmt.Fprintf(&b, "| --- | --- | --- | ---: | --- |\n")
	for _, p := range r.Interop.Protocols {
		fmt.Fprintf(&b, "| `%s` | `%s` | **%s** | %d | %s |\n",
			p.ID, p.Mode, p.Verdict, p.DurationMs, escapePipes(p.Summary))
		for _, ck := range p.Checks {
			fmt.Fprintf(&b, "| ↳ `%s` | `%s` | **%s** | %d | %s |\n",
				ck.ID, ck.Category, ck.Verdict, ck.DurationMs, escapePipes(ck.Evidence))
		}
	}
	fmt.Fprintf(&b, "\n")

	return b.String()
}

// WriteReceipts writes conformance-receipt.json and conformance-receipt.md cleanly.
func WriteReceipts(r ConformanceReceipt, jsonPath, mdPath string) error {
	if jsonPath != "" {
		if err := os.MkdirAll(filepath.Dir(jsonPath), 0o755); err != nil {
			return fmt.Errorf("mkdir for json receipt: %w", err)
		}
		data, err := r.MarshalCanonicalJSON()
		if err != nil {
			return fmt.Errorf("marshal json receipt: %w", err)
		}
		if err := os.WriteFile(jsonPath, data, 0o644); err != nil {
			return fmt.Errorf("write json receipt: %w", err)
		}
	}
	if mdPath != "" {
		if err := os.MkdirAll(filepath.Dir(mdPath), 0o755); err != nil {
			return fmt.Errorf("mkdir for markdown receipt: %w", err)
		}
		if err := os.WriteFile(mdPath, []byte(r.RenderMarkdown()), 0o644); err != nil {
			return fmt.Errorf("write markdown receipt: %w", err)
		}
	}
	return nil
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func escapePipes(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}
