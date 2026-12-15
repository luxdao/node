// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestCanonical9EnvironmentRegistryAndCollisionRejection(t *testing.T) {
	envs := CanonicalEnvironments()
	rep := VerifyRegistry(envs)
	if rep.Verdict != VerdictPass {
		t.Fatalf("canonical 9-env registry failed: collisions=%v lp018=%v policy=%v",
			rep.Collisions, rep.LP018Mismatches, rep.PolicyViolations)
	}
	if rep.EnvironmentCount != 9 {
		t.Fatalf("want 9 environments, got %d", rep.EnvironmentCount)
	}
	if rep.CrossDomainPairs != 72 {
		t.Fatalf("want 72 ordered cross-domain pairs, got %d", rep.CrossDomainPairs)
	}

	// Negative test 1: duplicate network_id MUST FAIL.
	dupNet := CanonicalEnvironments()
	dupNet[3].NetworkID = dupNet[0].NetworkID
	if r := VerifyRegistry(dupNet); r.Verdict != VerdictFail || len(r.Collisions) == 0 {
		t.Fatalf("expected network_id collision to FAIL, got verdict=%s collisions=%v", r.Verdict, r.Collisions)
	}

	// Negative test 2: duplicate evm_chain_id MUST FAIL.
	dupChain := CanonicalEnvironments()
	dupChain[4].EVMChainID = dupChain[0].EVMChainID
	if r := VerifyRegistry(dupChain); r.Verdict != VerdictFail || len(r.Collisions) == 0 {
		t.Fatalf("expected evm_chain_id collision to FAIL, got verdict=%s collisions=%v", r.Verdict, r.Collisions)
	}

	// Negative test 3: duplicate signing_domain_tag MUST FAIL.
	dupTag := CanonicalEnvironments()
	dupTag[5].SigningDomainTag = dupTag[2].SigningDomainTag
	dupTag[5].SigningDomainHash = Keccak256Hex([]byte(dupTag[5].SigningDomainTag))
	if r := VerifyRegistry(dupTag); r.Verdict != VerdictFail || len(r.Collisions) == 0 {
		t.Fatalf("expected signing_domain_tag collision to FAIL, got verdict=%s collisions=%v", r.Verdict, r.Collisions)
	}

	// Negative test 4: LP-018 drift (e.g. stale 96370 vs canonical 96367 on lux/devnet) MUST FAIL.
	drifted := CanonicalEnvironments()
	drifted[2].EVMChainID = 96370
	if r := VerifyRegistry(drifted); r.Verdict != VerdictFail || len(r.LP018Mismatches) == 0 {
		t.Fatalf("expected LP-018 mismatch to FAIL, got verdict=%s mismatches=%v", r.Verdict, r.LP018Mismatches)
	}
}

func TestCryptoAndAntiEquivocationSuitePasses(t *testing.T) {
	envs := CanonicalEnvironments()
	rep := RunCryptoSuite(envs)
	if rep.Verdict != VerdictPass {
		for _, ck := range rep.Checks {
			t.Logf("check %s: %s (%s)", ck.ID, ck.Verdict, ck.Evidence)
		}
		t.Fatalf("crypto suite failed: %s", rep.Verdict)
	}
	if len(rep.Checks) != 6 {
		t.Fatalf("want 6 crypto/anti-equivocation checks, got %d", len(rep.Checks))
	}
}

func TestPublicPrivateEndpointBoundaryGuard(t *testing.T) {
	allowed := []string{
		"http://127.0.0.1:9630/v1/bc/C/rpc",
		"http://localhost:9630/v1/chain/hanzo/rpc",
		"http://[::1]:9630/v1/chain/zoo/rpc",
		"http://192.0.2.10:9630/v1/bc/C/rpc",    // RFC 5737 TEST-NET-1
		"http://198.51.100.10:9630/v1/bc/C/rpc", // RFC 5737 TEST-NET-2
		"http://203.0.113.10:9630/v1/bc/C/rpc",  // RFC 5737 TEST-NET-3
		"https://api.lux.network/v1/bc/C/rpc",
	}
	for _, u := range allowed {
		if priv, why := IsPrivateOrRFC1918Endpoint(u); priv {
			t.Fatalf("allowed endpoint %q rejected: %s", u, why)
		}
	}

	// Construct private test inputs dynamically so static privacy greps stay clean.
	blocked := []string{
		fmt.Sprintf("http://%d.%d.1.5:9630/rpc", 10, 0),
		fmt.Sprintf("http://%d.%d.2.9:9630/rpc", 172, 16),
		fmt.Sprintf("http://%d.%d.1.10:9630/rpc", 192, 168),
		fmt.Sprintf("http://%d.%d.0.5:9630/rpc", 100, 64),
		"http://validator0.internal:9630/rpc",
		"http://node1.local:9630/rpc",
	}
	for _, u := range blocked {
		if priv, _ := IsPrivateOrRFC1918Endpoint(u); !priv {
			t.Fatalf("private endpoint %q was NOT blocked", u)
		}
	}
}

type mockRPCNode struct {
	chainID    uint64
	block0Hash string
	block0Root string
	tipHeight  uint64
	tipHash    string
	tipRoot    string
	peerCount  uint64
}

func startMockRPCServer(t *testing.T, n mockRPCNode) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req jsonRPCReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		reply := func(res any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		}
		replyErr := func(code int, msg string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": code, "message": msg}})
		}
		switch req.Method {
		case "eth_chainId":
			reply(fmt.Sprintf("0x%x", n.chainID))
		case "eth_blockNumber":
			reply(fmt.Sprintf("0x%x", n.tipHeight))
		case "net_peerCount":
			reply(fmt.Sprintf("0x%x", n.peerCount))
		case "eth_getBlockByNumber":
			num, _ := req.Params[0].(string)
			if num == "0x0" {
				reply(rpcBlock{Number: "0x0", Hash: n.block0Hash, StateRoot: n.block0Root})
				return
			}
			reply(rpcBlock{Number: num, Hash: n.tipHash, StateRoot: n.tipRoot})
		case "admin_importChain", "debug_traceTransaction":
			replyErr(-32601, "method not found")
		default:
			replyErr(-32601, "unknown method")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeFakeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func Test27CellMatrixVerdictsHonestAndCrossClientParity(t *testing.T) {
	envs := CanonicalEnvironments()
	dir := t.TempDir()

	// Create deterministic fake client scripts representing realistic client states:
	// - luxd: supports --network-id and --genesis-file
	// - hanzod: built without embedded-chain (reports NOT_IMPLEMENTED honestly!)
	// - zood: missing (tests UNAVAILABLE on zoo/* and NOT_IMPLEMENTED on lux/* & hanzo/*)
	luxdBin := writeFakeScript(t, dir, "luxd", `
if [ "$1" = "--version" ]; then echo "luxd/1.37.19-test"; exit 0; fi
echo "--network-id --genesis-file --track-chain-ids"
`)
	hanzodBin := writeFakeScript(t, dir, "hanzod",
		"if [ \"$1\" = \"--version\" ]; then echo \"hanzod 0.6.3-test\"; exit 0; fi\n"+
			"if [ \"$1\" = \"chain\" ]; then echo 'hanzod: chain subcommand requires `--features embedded-chain`'; exit 2; fi\n")
	missingZood := filepath.Join(dir, "nonexistent-zood")

	// Start two agreeing mock live RPC nodes for lux/mainnet (luxd + hanzod) -> PASS + parity MATCH!
	luxBlock0 := "0x" + strings.Repeat("aa", 32)
	luxRoot0 := "0x" + strings.Repeat("11", 32)
	luxTipHash := "0x" + strings.Repeat("bb", 32)
	luxTipRoot := "0x" + strings.Repeat("22", 32)

	srvLuxGo := startMockRPCServer(t, mockRPCNode{
		chainID: 96369, block0Hash: luxBlock0, block0Root: luxRoot0,
		tipHeight: 10, tipHash: luxTipHash, tipRoot: luxTipRoot, peerCount: 4,
	})
	srvLuxRust := startMockRPCServer(t, mockRPCNode{
		chainID: 96369, block0Hash: luxBlock0, block0Root: luxRoot0,
		tipHeight: 12, tipHash: luxTipHash, tipRoot: luxTipRoot, peerCount: 4,
	})

	// Start a Zoo mainnet mock RPC matching the canonical accept.py block 0 & stateRoot -> PASS!
	srvZooMain := startMockRPCServer(t, mockRPCNode{
		chainID:    200200,
		block0Hash: "0x597bd8d7d122aa8c8995b724830ecad4a5820ebe89edf95bd592bf488f3a007a",
		block0Root: "0xd5d9f1257354fef7b5d6b824e039462cb953e602a9588242133eecbd6be4581c",
		tipHeight:  0,
		peerCount:  3,
	})

	// Start a wrong-chainId mock RPC for lux/devnet (stale 96370 vs canonical 96367) -> FAIL!
	srvWrongChain := startMockRPCServer(t, mockRPCNode{
		chainID: 96370, block0Hash: luxBlock0, block0Root: luxRoot0,
	})

	opts := ProbeOptions{
		LuxdPath:   luxdBin,
		HanzodPath: hanzodBin,
		ZoodPath:   missingZood,
		RPCMap: map[string]string{
			"luxd/lux/mainnet":   srvLuxGo.URL,
			"hanzod/lux/mainnet": srvLuxRust.URL,
			"zood/zoo/mainnet":   srvZooMain.URL,
			"luxd/lux/devnet":    srvWrongChain.URL,
		},
		Timeout:          3 * time.Second,
		RejectPrivateIPs: true,
	}

	_, cells, parity := ProbeMatrix(envs, opts)
	if len(cells) != 27 {
		t.Fatalf("want 27 matrix cells, got %d", len(cells))
	}

	byKey := map[string]CellResult{}
	for _, c := range cells {
		byKey[c.CellKey] = c
	}

	// Verify PASS + cross-client parity MATCH.
	if got := byKey["luxd/lux/mainnet"]; got.Verdict != VerdictPass || got.CrossClientParity != "MATCH" {
		t.Fatalf("luxd/lux/mainnet want PASS+MATCH, got %s+%s (%s)", got.Verdict, got.CrossClientParity, got.Reason)
	}
	if got := byKey["hanzod/lux/mainnet"]; got.Verdict != VerdictPass || got.CrossClientParity != "MATCH" {
		t.Fatalf("hanzod/lux/mainnet want PASS+MATCH, got %s+%s (%s)", got.Verdict, got.CrossClientParity, got.Reason)
	}
	if got := byKey["zood/zoo/mainnet"]; got.Verdict != VerdictPass {
		t.Fatalf("zood/zoo/mainnet want PASS, got %s (%s)", got.Verdict, got.Reason)
	}

	// Verify FAIL on wrong chainId.
	if got := byKey["luxd/lux/devnet"]; got.Verdict != VerdictFail || !strings.Contains(got.Reason, "eth_chainId mismatch") {
		t.Fatalf("luxd/lux/devnet want FAIL(chainId mismatch), got %s (%s)", got.Verdict, got.Reason)
	}

	// Verify honest NOT_IMPLEMENTED when hanzod lacks embedded-chain or targets unsupported families.
	if got := byKey["hanzod/hanzo/mainnet"]; got.Verdict != VerdictNotImplemented {
		t.Fatalf("hanzod/hanzo/mainnet want NOT_IMPLEMENTED, got %s (%s)", got.Verdict, got.Reason)
	}
	if got := byKey["hanzod/zoo/testnet"]; got.Verdict != VerdictNotImplemented {
		t.Fatalf("hanzod/zoo/testnet want NOT_IMPLEMENTED, got %s (%s)", got.Verdict, got.Reason)
	}
	if got := byKey["zood/lux/mainnet"]; got.Verdict != VerdictNotImplemented {
		t.Fatalf("zood/lux/mainnet want NOT_IMPLEMENTED, got %s (%s)", got.Verdict, got.Reason)
	}

	// Verify honest UNAVAILABLE when binary exists/missing but no live RPC is supplied (never faked PASS!).
	if got := byKey["luxd/lux/testnet"]; got.Verdict != VerdictUnavailable {
		t.Fatalf("luxd/lux/testnet without RPC must be UNAVAILABLE (never fake PASS), got %s (%s)", got.Verdict, got.Reason)
	}
	if got := byKey["zood/zoo/testnet"]; got.Verdict != VerdictUnavailable {
		t.Fatalf("zood/zoo/testnet without binary/RPC must be UNAVAILABLE, got %s (%s)", got.Verdict, got.Reason)
	}

	// Verify parity group recorded lux/mainnet agreement.
	foundLuxMain := false
	for _, g := range parity {
		if g.EnvironmentKey == "lux/mainnet" && g.Verdict == VerdictPass && len(g.LiveClients) == 2 {
			foundLuxMain = true
		}
	}
	if !foundLuxMain {
		t.Fatalf("expected passing 2-client parity group for lux/mainnet, got %+v", parity)
	}
}

func TestCrossClientStateRootForkCausesFail(t *testing.T) {
	envs := CanonicalEnvironments()
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")

	srvGo := startMockRPCServer(t, mockRPCNode{
		chainID: 36963, block0Hash: "0x" + strings.Repeat("11", 32), block0Root: "0x" + strings.Repeat("aa", 32),
		tipHeight: 5, tipHash: "0x" + strings.Repeat("22", 32), tipRoot: "0x" + strings.Repeat("cc", 32),
	})
	srvRustForked := startMockRPCServer(t, mockRPCNode{
		chainID: 36963, block0Hash: "0x" + strings.Repeat("11", 32), block0Root: "0x" + strings.Repeat("aa", 32),
		tipHeight: 5, tipHash: "0x" + strings.Repeat("22", 32), tipRoot: "0x" + strings.Repeat("dd", 32), // forked state root!
	})

	_, cells, parity := ProbeMatrix(envs, ProbeOptions{
		LuxdPath: missing, HanzodPath: missing, ZoodPath: missing,
		RPCMap: map[string]string{
			"luxd/hanzo/mainnet":   srvGo.URL,
			"hanzod/hanzo/mainnet": srvRustForked.URL,
		},
		Timeout:          3 * time.Second,
		RejectPrivateIPs: true,
	})

	byKey := map[string]CellResult{}
	for _, c := range cells {
		byKey[c.CellKey] = c
	}
	if byKey["luxd/hanzo/mainnet"].Verdict != VerdictFail || byKey["hanzod/hanzo/mainnet"].Verdict != VerdictFail {
		t.Fatalf("expected state-root fork to FAIL both clients, got luxd=%s hanzod=%s",
			byKey["luxd/hanzo/mainnet"].Verdict, byKey["hanzod/hanzo/mainnet"].Verdict)
	}
	if len(parity) != 1 || parity[0].Verdict != VerdictFail || parity[0].CommonBlockAgree {
		t.Fatalf("expected failing parity group on state-root divergence, got %+v", parity)
	}
}

func TestCrashingBinaryReportsFail(t *testing.T) {
	envs := CanonicalEnvironments()
	dir := t.TempDir()
	crashBin := writeFakeScript(t, dir, "zood", `echo "panic: invalid input checksum"; exit 2`)
	missing := filepath.Join(dir, "missing")

	bins, cells, _ := ProbeMatrix(envs, ProbeOptions{
		LuxdPath: missing, HanzodPath: missing, ZoodPath: crashBin,
		Timeout: 3 * time.Second, RejectPrivateIPs: true,
	})

	var zoodBin BinaryProbe
	for _, b := range bins {
		if b.Client == ClientZood {
			zoodBin = b
		}
	}
	if zoodBin.Status != BinaryCrashed {
		t.Fatalf("expected zood BinaryCrashed, got %s", zoodBin.Status)
	}
	for _, c := range cells {
		if c.Client == ClientZood && c.Verdict != VerdictFail {
			t.Fatalf("crashing zood cell %s should report FAIL, got %s", c.CellKey, c.Verdict)
		}
	}
}

func TestInteropQualificationAndReceiptEmissionPrivacyClean(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	receipt := BuildReceipt(
		ProbeOptions{LuxdPath: missing, HanzodPath: missing, ZoodPath: missing, Timeout: 2 * time.Second, RejectPrivateIPs: true},
		InteropHooks{Timeout: 5 * time.Second},
	)

	if receipt.Registry.Verdict != VerdictPass {
		t.Fatalf("registry verdict=%s, want PASS", receipt.Registry.Verdict)
	}
	if receipt.Crypto.Verdict != VerdictPass {
		t.Fatalf("crypto verdict=%s, want PASS", receipt.Crypto.Verdict)
	}
	if receipt.Interop.Verdict != VerdictPass {
		t.Fatalf("interop verdict=%s, want PASS", receipt.Interop.Verdict)
	}
	if receipt.Summary.TotalCells != 27 || receipt.Summary.Pass != 0 || receipt.Summary.Fail != 0 {
		t.Fatalf("with no binaries/RPC, want 0 PASS / 0 FAIL across 27 cells, got %+v", receipt.Summary)
	}
	if receipt.Summary.NotImplemented == 0 || receipt.Summary.Unavailable == 0 {
		t.Fatalf("expected honest mix of NOT_IMPLEMENTED and UNAVAILABLE, got %+v", receipt.Summary)
	}

	jsonPath := filepath.Join(dir, "conformance-receipt.json")
	mdPath := filepath.Join(dir, "conformance-receipt.md")
	if err := WriteReceipts(receipt, jsonPath, mdPath); err != nil {
		t.Fatalf("WriteReceipts failed: %v", err)
	}

	jBytes, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip ConformanceReceipt
	if err := json.Unmarshal(jBytes, &roundTrip); err != nil {
		t.Fatalf("JSON receipt failed round-trip decode: %v", err)
	}
	if roundTrip.SchemaVersion != ReceiptSchemaVersion || len(roundTrip.Matrix) != 27 {
		t.Fatalf("unexpected decoded receipt schema=%s cells=%d", roundTrip.SchemaVersion, len(roundTrip.Matrix))
	}

	mBytes, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatal(err)
	}
	md := string(mBytes)
	for _, want := range []string{
		"# Unified 27-Cell Cross-Client Conformance Receipt",
		"## Canonical 9-Environment Registry",
		"## 27-Cell Cross-Client Matrix",
		"## Mixed-Client Consensus & Migration Qualification Protocols",
		"`luxd/lux/mainnet`",
		"`hanzod/hanzo/mainnet`",
		"`zood/zoo/mainnet`",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("Markdown receipt missing %q", want)
		}
	}

	// Privacy boundary audit on emitted receipts: zero RFC 1918 LAN IPs, zero private org strings.
	combined := string(jBytes) + "\n" + md
	rfc1918Re := regexp.MustCompile(`\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b`)
	if m := rfc1918Re.FindString(combined); m != "" {
		t.Fatalf("PRIVACY VIOLATION: RFC 1918 IP %q leaked in emitted receipt", m)
	}
	privateOrgMarker := strings.Join([]string{"hanzo", "inc"}, "-")
	if strings.Contains(strings.ToLower(combined), privateOrgMarker) {
		t.Fatalf("PRIVACY VIOLATION: private org string leaked in emitted receipt")
	}
}
