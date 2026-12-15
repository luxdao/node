// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestTargets27MatrixCompletenessAndCanonicalIDs(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "targets-27.json"))
	if err != nil {
		t.Fatalf("read targets-27.json: %v", err)
	}
	var m TargetMatrix
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse targets-27.json: %v", err)
	}
	if m.LPContract != "LP-10600" {
		t.Fatalf("lp_contract = %q, want LP-10600", m.LPContract)
	}
	if len(m.Targets) != 27 {
		t.Fatalf("targets count = %d, want 27", len(m.Targets))
	}

	wantNetID := map[string]uint32{"mainnet": 1, "testnet": 2, "devnet": 3}
	wantChainID := map[string]map[string]uint64{
		"lux":   {"mainnet": 96369, "testnet": 96368, "devnet": 96367},
		"hanzo": {"mainnet": 36963, "testnet": 36962, "devnet": 36964},
		"zoo":   {"mainnet": 200200, "testnet": 200201, "devnet": 200202},
	}

	seen := map[string]bool{}
	for _, tgt := range m.Targets {
		if seen[tgt.ID] {
			t.Fatalf("duplicate target id %q", tgt.ID)
		}
		seen[tgt.ID] = true
		if tgt.NetworkID != wantNetID[tgt.Environment] {
			t.Fatalf("%s: network_id = %d, want %d", tgt.ID, tgt.NetworkID, wantNetID[tgt.Environment])
		}
		if tgt.EVMChainID != wantChainID[tgt.Network][tgt.Environment] {
			t.Fatalf("%s: evm_chain_id = %d, want %d", tgt.ID, tgt.EVMChainID, wantChainID[tgt.Network][tgt.Environment])
		}
		if tgt.SecurityProfile != "strict-pq" || tgt.SecurityProfileByte != 1 {
			t.Fatalf("%s: expected strict-pq (0x01), got %q (0x%02x)", tgt.ID, tgt.SecurityProfile, tgt.SecurityProfileByte)
		}
		if tgt.Status == "pass" {
			t.Fatalf("%s: baseline target status must not fabricate a pass before live qualification", tgt.ID)
		}
	}
	for _, c := range []string{"go", "rust", "cpp"} {
		for _, n := range []string{"lux", "hanzo", "zoo"} {
			for _, e := range []string{"mainnet", "testnet", "devnet"} {
				id := c + "-" + n + "-" + e
				if !seen[id] {
					t.Fatalf("missing required matrix cell %q", id)
				}
			}
		}
	}
}

func TestMixedQuorumScenariosComplete(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "mixed-quorum-scenarios.json"))
	if err != nil {
		t.Fatalf("read mixed-quorum-scenarios.json: %v", err)
	}
	var cat ScenarioCatalog
	if err := json.Unmarshal(raw, &cat); err != nil {
		t.Fatalf("parse mixed-quorum-scenarios.json: %v", err)
	}
	want := map[string]bool{
		"mixed-quorum-2G-1R-1C":                 false,
		"mixed-quorum-1G-2R-1C":                 false,
		"mixed-quorum-1G-1R-2C":                 false,
		"snapshot-crossover":                    false,
		"plane-a-hip1482-ha-failover-isolation": false,
	}
	for _, s := range cat.Scenarios {
		if _, ok := want[s.ID]; ok {
			want[s.ID] = true
		}
	}
	for id, found := range want {
		if !found {
			t.Fatalf("missing required scenario %q", id)
		}
	}
}

// TestLP10600EvaluatorRules verifies all 5 normative LP-10600 failure cases:
//  1. one implementation answering a field wrongly -> FAIL
//  2. one implementation printing no row (silence) -> FAIL
//  3. one implementation printing SKIPPED for every field -> FAIL
//  4. every implementation but one printing SKIPPED (1 running + recording) -> FAIL
//  5. two implementations declining complementary fields leaving <2 running -> FAIL
func TestLP10600EvaluatorRules(t *testing.T) {
	vecs := []vecRow{{id: "V1", label: "P"}, {id: "V2", label: "P"}}
	fields := []string{"parse", "id"}
	okRow := evalRow{fields: []string{"ok", "aa"}, note: "ok"}
	badRow := evalRow{fields: []string{"ok", "ff"}, note: "bad"}
	skipAll := evalRow{fields: []string{notEvaluated, notEvaluated}, note: "skip"}

	mkVoice := func(name string, rec bool, rows map[string]evalRow) *evalVoice {
		return &evalVoice{name: name, recorded: rec, rows: rows}
	}

	// Happy path: 2 running voices + recording agree on every field.
	res := evaluateDifferential("test", vecs, fields, []*evalVoice{
		mkVoice("go", false, map[string]evalRow{"V1": okRow, "V2": okRow}),
		mkVoice("rust", false, map[string]evalRow{"V1": okRow, "V2": okRow}),
		mkVoice("corpus", true, map[string]evalRow{"V1": okRow, "V2": okRow}),
	}, true)
	if !res.LP10600Compliant || res.Status != "pass" {
		t.Fatalf("expected clean pass, got %+v", res)
	}

	// Case 1: wrong answer fails.
	res = evaluateDifferential("test", vecs, fields, []*evalVoice{
		mkVoice("go", false, map[string]evalRow{"V1": okRow, "V2": okRow}),
		mkVoice("rust", false, map[string]evalRow{"V1": badRow, "V2": okRow}),
		mkVoice("corpus", true, map[string]evalRow{"V1": okRow, "V2": okRow}),
	}, true)
	if res.LP10600Compliant || res.DisagreementsTotal == 0 {
		t.Fatalf("LP-10600 Case 1 must fail on wrong answer: %+v", res)
	}

	// Case 2: silence fails.
	res = evaluateDifferential("test", vecs, fields, []*evalVoice{
		mkVoice("go", false, map[string]evalRow{"V1": okRow, "V2": okRow}),
		mkVoice("rust", false, map[string]evalRow{"V1": okRow}),
		mkVoice("cpp", false, map[string]evalRow{"V1": okRow, "V2": okRow}),
	}, true)
	if res.LP10600Compliant || res.ByImpl["rust"].VectorsSilent != 1 {
		t.Fatalf("LP-10600 Case 2 must fail on silent row: %+v", res)
	}

	// Case 3: SKIPPED fails even when 2 other running voices agree.
	res = evaluateDifferential("test", vecs, fields, []*evalVoice{
		mkVoice("go", false, map[string]evalRow{"V1": okRow, "V2": okRow}),
		mkVoice("rust", false, map[string]evalRow{"V1": okRow, "V2": okRow}),
		mkVoice("cpp", false, map[string]evalRow{"V1": skipAll, "V2": skipAll}),
	}, true)
	if res.LP10600Compliant || res.SkippedFieldsTotal != 4 {
		t.Fatalf("LP-10600 Case 3 must fail on SKIPPED: %+v", res)
	}

	// Case 4: 1 running voice + recorded expected.tsv NEVER satisfies >=2 running.
	res = evaluateDifferential("test", vecs, fields, []*evalVoice{
		mkVoice("go", false, map[string]evalRow{"V1": okRow, "V2": okRow}),
		mkVoice("rust", false, map[string]evalRow{"V1": skipAll, "V2": skipAll}),
		mkVoice("corpus", true, map[string]evalRow{"V1": okRow, "V2": okRow}),
	}, true)
	if res.LP10600Compliant || res.UncoveredFields != 4 {
		t.Fatalf("LP-10600 Case 4 must treat recording as non-voting: %+v", res)
	}

	// Case 5: complementary declines leave <2 running voices on a field.
	res = evaluateDifferential("test", vecs, fields, []*evalVoice{
		mkVoice("go", false, map[string]evalRow{"V1": {fields: []string{"ok", notEvaluated}}, "V2": okRow}),
		mkVoice("rust", false, map[string]evalRow{"V1": {fields: []string{notEvaluated, "aa"}}, "V2": okRow}),
		mkVoice("corpus", true, map[string]evalRow{"V1": okRow, "V2": okRow}),
	}, true)
	if res.LP10600Compliant || res.UncoveredFields != 2 {
		t.Fatalf("LP-10600 Case 5 must fail on uncovered fields: %+v", res)
	}
}

func TestQualifyCellsPQHandshakeV2Gates(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "targets-27.json"))
	if err != nil {
		t.Fatalf("read targets-27.json: %v", err)
	}
	var m TargetMatrix
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse targets-27.json: %v", err)
	}

	cons := ConsensusSuiteResult{
		Status: "pass",
		ByImpl: map[string]ConsensusClientResult{
			"go":   {Status: "pass"},
			"rust": {Status: "pass"},
			"cpp":  {Status: "pass"},
		},
	}
	diffOK := DifferentialSuiteResult{
		Status:           "pass",
		LP10600Compliant: true,
		ByImpl: map[string]*ImplDiffStats{
			"go":   {},
			"rust": {},
			"cpp":  {},
		},
	}

	// When rust_v2=false and cpp_v2=false, Rust and C++ cells fail pq_handshake_v2_wire.
	cellsFail, _ := qualifyCells(m, cons, diffOK, diffOK, MixedQuorumSuiteResult{
		GoWireBridgeStatus:      "pass",
		RustPQHandshakeV2Status: "fail",
		CppPQHandshakeV2Status:  "fail",
		RustPQHandshakeV2Ready:  false,
		CppPQHandshakeV2Ready:   false,
	})
	for _, c := range cellsFail {
		if c.Client == "go" && c.Gates["pq_handshake_v2_wire"] != "pass" {
			t.Fatalf("%s: go pq_handshake_v2_wire = %q, want pass", c.ID, c.Gates["pq_handshake_v2_wire"])
		}
		if (c.Client == "rust" || c.Client == "cpp") && c.Gates["pq_handshake_v2_wire"] != "fail" {
			t.Fatalf("%s: %s pq_handshake_v2_wire = %q, want fail", c.ID, c.Client, c.Gates["pq_handshake_v2_wire"])
		}
	}

	// When rust_v2=true and cpp_v2=true, all 27 cells pass pq_handshake_v2_wire with zero failed gates.
	cellsPass, summary := qualifyCells(m, cons, diffOK, diffOK, MixedQuorumSuiteResult{
		GoWireBridgeStatus:      "pass",
		RustPQHandshakeV2Status: "pass",
		CppPQHandshakeV2Status:  "pass",
		RustPQHandshakeV2Ready:  true,
		CppPQHandshakeV2Ready:   true,
	})
	if summary.Total != 27 || summary.Fail != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	for _, c := range cellsPass {
		if c.Gates["pq_handshake_v2_wire"] != "pass" {
			t.Fatalf("%s: pq_handshake_v2_wire = %q, want pass", c.ID, c.Gates["pq_handshake_v2_wire"])
		}
		for g, st := range c.Gates {
			if st == "fail" {
				t.Fatalf("%s: unexpected fail gate %s", c.ID, g)
			}
		}
	}
}
