// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

// Unified 27-Cell Cross-Client Conformance & Mixed-Client Interop Harness.
//
// Evaluates:
//   - Canonical 9-environment registry & signing-domain isolation
//   - 27-cell client capability, binary & live RPC matrix
//     ({luxd (Go), hanzod (Rust), zood (C++)} x {lux, hanzo, zoo} x {mainnet, testnet, devnet})
//   - Cross-client cryptographic & envelope determinism (Keccak-256, ML-DSA-65,
//     RFC-6962 weighted Merkle, hanzo-receipt-v1, durable vote-guard)
//   - Mixed-client consensus & migration qualification protocols
//   - Canonical machine-readable JSON & Markdown receipt emission
//
// Strictly public open-source infrastructure: zero private hostnames, zero
// RFC 1918 LAN IPs, zero secrets. All endpoints are supplied via CLI flags or
// environment variables (defaulting only to localhost / RFC 5737 examples).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func loadRPCMap(spec string) (map[string]string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = strings.TrimSpace(os.Getenv("CONFORMANCE_RPC_MAP"))
	}
	if spec == "" {
		return nil, nil
	}
	var raw []byte
	if strings.HasPrefix(spec, "{") {
		raw = []byte(spec)
	} else {
		var err error
		raw, err = os.ReadFile(spec)
		if err != nil {
			return nil, fmt.Errorf("read --rpc-map %q: %w", spec, err)
		}
	}
	out := map[string]string{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse --rpc-map JSON: %w", err)
	}
	return out, nil
}

func main() {
	var (
		luxdPath         string
		hanzodPath       string
		zoodPath         string
		rpcMapSpec       string
		outDir           string
		jsonOut          string
		mdOut            string
		snapshotHook     string
		partitionHook    string
		timeout          time.Duration
		rejectPrivateIPs bool
		requireAllPass   bool
		printMD          bool
	)

	flag.StringVar(&luxdPath, "luxd", "", "path to luxd (Go) binary (default: $LUXD_BIN or PATH)")
	flag.StringVar(&hanzodPath, "hanzod", "", "path to hanzod (Rust) binary (default: $HANZOD_BIN or PATH)")
	flag.StringVar(&zoodPath, "zood", "", "path to zood (C++) binary (default: $ZOOD_BIN or PATH)")
	flag.StringVar(&rpcMapSpec, "rpc-map", "", "JSON file or inline JSON mapping '<client>/<family>/<env>' -> RPC URL (or $CONFORMANCE_RPC_MAP)")
	flag.StringVar(&outDir, "out-dir", ".", "directory for conformance-receipt.json and conformance-receipt.md")
	flag.StringVar(&jsonOut, "json-out", "", "explicit path for JSON receipt (overrides --out-dir)")
	flag.StringVar(&mdOut, "md-out", "", "explicit path for Markdown receipt (overrides --out-dir)")
	flag.StringVar(&snapshotHook, "snapshot-hook", "", "optional live cross-client snapshot restore hook executable")
	flag.StringVar(&partitionHook, "partition-hook", "", "optional live Byzantine/partition injection hook executable")
	flag.DurationVar(&timeout, "timeout", 5*time.Second, "per-probe timeout")
	flag.BoolVar(&rejectPrivateIPs, "reject-private-ips", true, "reject RFC 1918 LAN IPs and private hostnames in --rpc-map (loopback and RFC 5737 permitted)")
	flag.BoolVar(&requireAllPass, "require-all-pass", false, "exit non-zero unless all 27 cells report PASS")
	flag.BoolVar(&printMD, "print-md", false, "print the Markdown receipt to stdout")
	flag.Parse()

	rpcMap, err := loadRPCMap(rpcMapSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "conformance-matrix: %v\n", err)
		os.Exit(2)
	}

	if jsonOut == "" && outDir != "" {
		jsonOut = filepath.Join(outDir, "conformance-receipt.json")
	}
	if mdOut == "" && outDir != "" {
		mdOut = filepath.Join(outDir, "conformance-receipt.md")
	}

	receipt := BuildReceipt(
		ProbeOptions{
			LuxdPath:         luxdPath,
			HanzodPath:       hanzodPath,
			ZoodPath:         zoodPath,
			RPCMap:           rpcMap,
			Timeout:          timeout,
			RejectPrivateIPs: rejectPrivateIPs,
		},
		InteropHooks{
			SnapshotHook:  snapshotHook,
			PartitionHook: partitionHook,
			Timeout:       timeout * 6,
		},
	)

	if err := WriteReceipts(receipt, jsonOut, mdOut); err != nil {
		fmt.Fprintf(os.Stderr, "conformance-matrix: %v\n", err)
		os.Exit(1)
	}

	if printMD {
		fmt.Print(receipt.RenderMarkdown())
	} else {
		fmt.Printf("conformance-matrix: registry=%s crypto=%s interop=%s | 27-cell: PASS=%d FAIL=%d NOT_IMPLEMENTED=%d UNAVAILABLE=%d\n",
			receipt.Registry.Verdict, receipt.Crypto.Verdict, receipt.Interop.Verdict,
			receipt.Summary.Pass, receipt.Summary.Fail, receipt.Summary.NotImplemented, receipt.Summary.Unavailable)
		fmt.Printf("  receipts: %s, %s\n", jsonOut, mdOut)
	}

	if receipt.HasHardFailure() {
		os.Exit(1)
	}
	if requireAllPass && receipt.Summary.Pass != receipt.Summary.TotalCells {
		fmt.Fprintf(os.Stderr, "conformance-matrix: --require-all-pass set, but only %d/%d cells passed\n",
			receipt.Summary.Pass, receipt.Summary.TotalCells)
		os.Exit(1)
	}
}
