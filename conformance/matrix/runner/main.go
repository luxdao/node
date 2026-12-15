// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

// Unified 27-Target Cross-Client Conformance Matrix Runner (LP-10600).
//
// Evaluates live Go, Rust, and C++ conformance evaluators across:
//  1. Consensus corpus (Quasar PoP, Cert, Stake Floors, Verdicts)
//  2. 7-Chain differential (P, X, Q, Z, D, F, O — 942 vectors)
//  3. Precompile differential (EVM precompiles — 258 vectors)
//  4. Mixed-quorum wire bridge, PQHandshake V2, and HIP-1482 HA isolation
//
// Enforces LP-10600 strictly:
//   - SKIPPED is a failure, never a pass.
//   - Recorded expected.tsv files NEVER count toward the >=2 running
//     implementations required per field; disagreement with a recording fails.
//   - Missing evaluators or silent rows fail the differential.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const notEvaluated = "SKIPPED"

// --- Matrix & scenario schemas ---

type TargetMatrix struct {
	SchemaVersion string   `json:"schema_version"`
	LPContract    string   `json:"lp_contract"`
	RequiredGates []string `json:"required_gates"`
	Targets       []Target `json:"targets"`
}

type Target struct {
	ID                  string   `json:"id"`
	Client              string   `json:"client"`
	Network             string   `json:"network"`
	Environment         string   `json:"environment"`
	NetworkID           uint32   `json:"network_id"`
	EVMChainID          uint64   `json:"evm_chain_id"`
	SecurityProfile     string   `json:"security_profile"`
	SecurityProfileByte uint8    `json:"security_profile_byte"`
	PQHandshakeVersion  uint8    `json:"pq_handshake_version"`
	RequiredGates       []string `json:"required_gates"`
	Status              string   `json:"status"`
	BlockingGaps        []string `json:"blocking_gaps,omitempty"`
}

type ScenarioCatalog struct {
	SchemaVersion string     `json:"schema_version"`
	LPContract    string     `json:"lp_contract"`
	HAContract    string     `json:"ha_contract"`
	Scenarios     []Scenario `json:"scenarios"`
}

type Scenario struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Kind            string   `json:"kind"`
	WireHarnessTest string   `json:"wire_harness_test"`
	Assertions      []string `json:"assertions"`
}

// --- Receipt schema ---

type QualificationReceipt struct {
	SchemaVersion string                  `json:"schema_version"`
	LPContract    string                  `json:"lp_contract"`
	GeneratedAt   string                  `json:"generated_at_utc"`
	GitCommit     string                  `json:"git_commit"`
	HostOS        string                  `json:"host_os"`
	HostArch      string                  `json:"host_arch"`
	LPRules       LPRuleSummary           `json:"lp_rules_enforced"`
	Consensus     ConsensusSuiteResult    `json:"consensus"`
	Chains7       DifferentialSuiteResult `json:"chains_7"`
	Precompiles   DifferentialSuiteResult `json:"precompiles"`
	MixedQuorum   MixedQuorumSuiteResult  `json:"mixed_quorum"`
	Summary27     MatrixSummary27         `json:"summary_27"`
	Cells         []CellQualification     `json:"cells"`
	Scenarios     []ScenarioQualification `json:"scenarios"`
}

type LPRuleSummary struct {
	SkippedIsFail               bool `json:"skipped_is_fail"`
	MinRunningImplementations   int  `json:"min_running_implementations"`
	RecordingCountsTowardQuorum bool `json:"recording_counts_toward_quorum"`
	SilenceIsFail               bool `json:"silence_is_fail"`
}

type ConsensusClientResult struct {
	Status       string `json:"status"` // pass | fail | unavailable
	TestsPassed  int    `json:"tests_passed"`
	TestsFailed  int    `json:"tests_failed"`
	ChecksPassed int    `json:"checks_passed,omitempty"`
	PopCases     int    `json:"pop_cases,omitempty"`
	Command      string `json:"command"`
	Error        string `json:"error,omitempty"`
}

type ConsensusSuiteResult struct {
	Status string                           `json:"status"`
	ByImpl map[string]ConsensusClientResult `json:"by_client"`
}

type ImplDiffStats struct {
	VectorsAnswered   int      `json:"vectors_answered"`
	VectorsSilent     int      `json:"vectors_silent"`
	FieldsSkipped     int      `json:"fields_skipped"`
	Disagreements     int      `json:"disagreements"`
	ChainsCovered     []string `json:"chains_covered,omitempty"`
	MissingEvaluators []string `json:"missing_evaluators,omitempty"`
	RunErrors         []string `json:"run_errors,omitempty"`
}

type ChainCoverage struct {
	Vectors       int  `json:"vectors"`
	GoAnswered    int  `json:"go_answered"`
	RustAnswered  int  `json:"rust_answered"`
	CppAnswered   int  `json:"cpp_answered"`
	Disagreements int  `json:"disagreements"`
	Uncovered     int  `json:"uncovered_fields"`
	LP10600Pass   bool `json:"lp10600_pass"`
}

type DifferentialSuiteResult struct {
	Subject             string                    `json:"subject"`
	Status              string                    `json:"status"` // pass | fail
	LP10600Compliant    bool                      `json:"lp10600_compliant"`
	TotalVectors        int                       `json:"total_vectors"`
	FieldsPerVector     int                       `json:"fields_per_vector"`
	ComparedFields      []string                  `json:"compared_fields"`
	AgreedVectors       int                       `json:"agreed_vectors"`
	DisagreementsTotal  int                       `json:"disagreements_total"`
	DisagreementsByPair map[string]int            `json:"disagreements_by_pair"`
	UncoveredFields     int                       `json:"uncovered_fields"`
	SkippedFieldsTotal  int                       `json:"skipped_fields_total"`
	ByImpl              map[string]*ImplDiffStats `json:"by_client"`
	ByChain             map[string]*ChainCoverage `json:"by_chain,omitempty"`
}

type MixedQuorumSuiteResult struct {
	GoWireBridgeStatus      string `json:"go_wire_bridge_status"`
	GoTestsPassed           int    `json:"go_tests_passed"`
	GoTestsFailed           int    `json:"go_tests_failed"`
	RustPQHandshakeV2Status string `json:"rust_pq_handshake_v2_status"`
	RustPQTestsPassed       int    `json:"rust_pq_tests_passed"`
	RustPQTestsFailed       int    `json:"rust_pq_tests_failed"`
	CppPQHandshakeV1Status  string `json:"cpp_pq_handshake_v1_status"`
	CppPQHandshakeV2Status  string `json:"cpp_pq_handshake_v2_status"`
	CppPQHandshakeV2Ready   bool   `json:"cpp_pq_handshake_v2_ready"`
	RustPQHandshakeV2Ready  bool   `json:"rust_pq_handshake_v2_ready"`
	Note                    string `json:"note"`
}

type MatrixSummary27 struct {
	Total         int `json:"total"`
	QualifiedPass int `json:"qualified_pass"`
	Partial       int `json:"partial"`
	Fail          int `json:"fail"`
	Unimplemented int `json:"unimplemented"`
}

type CellQualification struct {
	ID              string            `json:"id"`
	Client          string            `json:"client"`
	Network         string            `json:"network"`
	Environment     string            `json:"environment"`
	NetworkID       uint32            `json:"network_id"`
	EVMChainID      uint64            `json:"evm_chain_id"`
	SecurityProfile string            `json:"security_profile"`
	Status          string            `json:"status"` // pass | partial | fail | unimplemented
	Gates           map[string]string `json:"gates"`
	BlockingGaps    []string          `json:"blocking_gaps,omitempty"`
}

type ScenarioQualification struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	WireHarnessTest string `json:"wire_harness_test"`
	HarnessStatus   string `json:"harness_status"`
	LiveDaemonReady bool   `json:"live_daemon_ready"`
	Note            string `json:"note"`
}

// --- Differential core (LP-10600) ---

type vecRow struct {
	id    string
	label string
}

type evalRow struct {
	fields []string
	note   string
}

type evalVoice struct {
	name     string
	recorded bool
	rows     map[string]evalRow
	missing  []string
	runErrs  []string
	chains   map[string]bool
}

type evalSpec struct {
	impl  string
	chain string
	bin   string
	args  []string
}

func readVectorsTSV(path string) ([]vecRow, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []vecRow
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<20), 1<<26)
	for s.Scan() {
		line := s.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 3 || parts[0] != "V" {
			return nil, fmt.Errorf("%s: bad vector line %q", path, line)
		}
		out = append(out, vecRow{id: parts[1], label: parts[2]})
	}
	return out, s.Err()
}

func parseResultLines(raw string, voice *evalVoice, numFields int) error {
	wantCols := numFields + 3
	s := bufio.NewScanner(strings.NewReader(raw))
	s.Buffer(make([]byte, 1<<20), 1<<26)
	for s.Scan() {
		line := s.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != wantCols || parts[0] != "R" {
			return fmt.Errorf("%s: bad result line (got %d cols, want %d): %q", voice.name, len(parts), wantCols, line)
		}
		id := parts[1]
		if _, dup := voice.rows[id]; dup {
			return fmt.Errorf("%s: duplicate row for vector %s", voice.name, id)
		}
		fields := append([]string(nil), parts[2:2+numFields]...)
		for i, fv := range fields {
			if fv == "" {
				return fmt.Errorf("%s: empty field[%d] on %s (must print SKIPPED)", voice.name, i, id)
			}
		}
		voice.rows[id] = evalRow{
			fields: fields,
			note:   parts[len(parts)-1],
		}
	}
	return s.Err()
}

// evaluateDifferential enforces LP-10600 strictly over live voices plus an
// optional recorded reference voice (which can dissent but NEVER votes toward
// the >=2 running-implementation quorum).
func evaluateDifferential(subject string, vecs []vecRow, fields []string, voices []*evalVoice, trackByChain bool) DifferentialSuiteResult {
	res := DifferentialSuiteResult{
		Subject:             subject,
		TotalVectors:        len(vecs),
		FieldsPerVector:     len(fields),
		ComparedFields:      append([]string(nil), fields...),
		DisagreementsByPair: map[string]int{},
		ByImpl:              map[string]*ImplDiffStats{},
	}
	if trackByChain {
		res.ByChain = map[string]*ChainCoverage{}
	}

	var runningVoices []*evalVoice
	for _, v := range voices {
		if v.recorded {
			continue
		}
		runningVoices = append(runningVoices, v)
		st := &ImplDiffStats{
			MissingEvaluators: append([]string(nil), v.missing...),
			RunErrors:         append([]string(nil), v.runErrs...),
		}
		for ch := range v.chains {
			st.ChainsCovered = append(st.ChainsCovered, ch)
		}
		sort.Strings(st.ChainsCovered)
		res.ByImpl[v.name] = st
	}

	for _, vec := range vecs {
		var cc *ChainCoverage
		if trackByChain {
			cc = res.ByChain[vec.label]
			if cc == nil {
				cc = &ChainCoverage{}
				res.ByChain[vec.label] = cc
			}
			cc.Vectors++
		}

		// Track silence per running implementation.
		for _, v := range runningVoices {
			if _, ok := v.rows[vec.id]; ok {
				res.ByImpl[v.name].VectorsAnswered++
				if trackByChain {
					switch v.name {
					case "go":
						cc.GoAnswered++
					case "rust":
						cc.RustAnswered++
					case "cpp":
						cc.CppAnswered++
					}
				}
			} else {
				res.ByImpl[v.name].VectorsSilent++
			}
		}

		rowOK := true
		for fi := range fields {
			type answer struct {
				name     string
				value    string
				recorded bool
			}
			var answers []answer
			for _, v := range voices {
				r, ok := v.rows[vec.id]
				if !ok {
					continue
				}
				val := r.fields[fi]
				if val == notEvaluated {
					if !v.recorded {
						res.ByImpl[v.name].FieldsSkipped++
						res.SkippedFieldsTotal++
					}
					continue
				}
				answers = append(answers, answer{name: v.name, value: val, recorded: v.recorded})
			}

			runningAnswers := 0
			for _, a := range answers {
				if !a.recorded {
					runningAnswers++
				}
			}
			if runningAnswers < 2 {
				res.UncoveredFields++
				if trackByChain {
					cc.Uncovered++
				}
				rowOK = false
				continue
			}

			for i := 0; i < len(answers); i++ {
				for j := i + 1; j < len(answers); j++ {
					if answers[i].value != answers[j].value {
						rowOK = false
						res.DisagreementsTotal++
						pair := answers[i].name + " vs " + answers[j].name
						res.DisagreementsByPair[pair]++
						if !answers[i].recorded {
							res.ByImpl[answers[i].name].Disagreements++
						}
						if !answers[j].recorded {
							res.ByImpl[answers[j].name].Disagreements++
						}
						if trackByChain {
							cc.Disagreements++
						}
					}
				}
			}
		}

		if rowOK {
			res.AgreedVectors++
		}
	}

	// LP-10600 pass rules:
	// - zero disagreements
	// - zero uncovered fields (<2 running voices)
	// - zero skipped fields (SKIPPED = fail)
	// - zero silent vectors on any running implementation
	// - zero missing evaluators or run errors
	allClean := res.DisagreementsTotal == 0 && res.UncoveredFields == 0 && res.SkippedFieldsTotal == 0
	for _, st := range res.ByImpl {
		if st.VectorsSilent > 0 || len(st.MissingEvaluators) > 0 || len(st.RunErrors) > 0 {
			allClean = false
		}
	}

	if trackByChain {
		for _, cc := range res.ByChain {
			cc.LP10600Pass = cc.Disagreements == 0 && cc.Uncovered == 0 &&
				cc.GoAnswered == cc.Vectors && cc.RustAnswered == cc.Vectors && cc.CppAnswered == cc.Vectors
		}
	}

	res.LP10600Compliant = allClean
	if allClean {
		res.Status = "pass"
	} else {
		res.Status = "fail"
	}
	return res
}

func sanitizeHome(s, home string) string {
	if home == "" {
		return s
	}
	return strings.ReplaceAll(s, home, "$HOME")
}

func runLiveDifferential(subject, vectorsPath, expectedPath, home string, fields []string, specs []evalSpec, trackByChain bool) (DifferentialSuiteResult, error) {
	vecs, err := readVectorsTSV(vectorsPath)
	if err != nil {
		return DifferentialSuiteResult{}, err
	}

	order := []string{"go", "rust", "cpp"}
	voiceMap := map[string]*evalVoice{}
	var voices []*evalVoice
	for _, name := range order {
		v := &evalVoice{name: name, rows: map[string]evalRow{}, chains: map[string]bool{}}
		voiceMap[name] = v
		voices = append(voices, v)
	}

	for _, sp := range specs {
		v := voiceMap[sp.impl]
		if v == nil {
			continue
		}
		if _, err := os.Stat(sp.bin); err != nil {
			v.missing = append(v.missing, fmt.Sprintf("%s:%s", sp.chain, sanitizeHome(sp.bin, home)))
			continue
		}
		cmdArgs := append(append([]string(nil), sp.args...), vectorsPath)
		cmd := exec.Command(sp.bin, cmdArgs...)
		out, err := cmd.Output()
		if err != nil {
			v.runErrs = append(v.runErrs, fmt.Sprintf("%s (%s): %v", sp.chain, sp.bin, err))
			continue
		}
		if err := parseResultLines(string(out), v, len(fields)); err != nil {
			v.runErrs = append(v.runErrs, fmt.Sprintf("%s: %v", sp.chain, err))
			continue
		}
		if sp.chain != "" {
			v.chains[sp.chain] = true
		}
	}

	if expectedPath != "" {
		raw, err := os.ReadFile(expectedPath)
		if err != nil {
			return DifferentialSuiteResult{}, err
		}
		rec := &evalVoice{name: "corpus", recorded: true, rows: map[string]evalRow{}}
		if err := parseResultLines(string(raw), rec, len(fields)); err != nil {
			return DifferentialSuiteResult{}, err
		}
		voices = append(voices, rec)
	}

	return evaluateDifferential(subject, vecs, fields, voices, trackByChain), nil
}

// --- Live consensus evaluators ---

var (
	reCppChecks = regexp.MustCompile(`checks:\s+(\d+)\s+passed,\s+(\d+)\s+failed`)
	reCppPop    = regexp.MustCompile(`pop_conformance:\s+(\d+)\s+cases match`)
)

func runConsensusEvaluators(repoRoot, consensusRustDir, consensusCppBuild, home string) ConsensusSuiteResult {
	out := ConsensusSuiteResult{
		ByImpl: map[string]ConsensusClientResult{},
	}

	// 1. Go consensus conformance
	{
		cmd := exec.Command("go", "test", "-v", "-count=1", "-timeout", "60s", "github.com/luxfi/consensus/conformance")
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off")
		raw, err := cmd.CombinedOutput()
		passed := strings.Count(string(raw), "--- PASS:")
		failed := strings.Count(string(raw), "--- FAIL:")
		res := ConsensusClientResult{
			TestsPassed: passed,
			TestsFailed: failed,
			Command:     "GOWORK=off GOPROXY=off go test -v -count=1 github.com/luxfi/consensus/conformance",
		}
		if err == nil && passed > 0 && failed == 0 {
			res.Status = "pass"
		} else {
			res.Status = "fail"
			res.Error = firstErrorLine(string(raw), err)
		}
		out.ByImpl["go"] = res
	}

	// 2. Rust consensus conformance (offline-first so we never hang or fail silently on proxy/network)
	{
		res := ConsensusClientResult{
			Command: "cargo test --offline --release --test conformance --test cert_conformance --test fpc_conformance --test pop_conformance --test verdict_conformance",
		}
		if _, err := os.Stat(filepath.Join(consensusRustDir, "Cargo.toml")); err != nil {
			res.Status = "unavailable"
			res.Error = "rust consensus crate not present at " + sanitizeHome(consensusRustDir, home)
		} else {
			cmd := exec.Command("cargo", "test", "--offline", "--release",
				"--test", "conformance",
				"--test", "cert_conformance",
				"--test", "fpc_conformance",
				"--test", "pop_conformance",
				"--test", "verdict_conformance")
			cmd.Dir = consensusRustDir
			raw, err := cmd.CombinedOutput()
			text := string(raw)
			rePassed := regexp.MustCompile(`(\d+)\s+passed;\s+(\d+)\s+failed`)
			for _, m := range rePassed.FindAllStringSubmatch(text, -1) {
				p, _ := strconv.Atoi(m[1])
				f, _ := strconv.Atoi(m[2])
				res.TestsPassed += p
				res.TestsFailed += f
			}
			if err == nil && res.TestsPassed > 0 && res.TestsFailed == 0 {
				res.Status = "pass"
			} else if strings.Contains(text, "offline") || strings.Contains(text, "failed to download") {
				res.Status = "unavailable"
				res.Error = firstErrorLine(text, err)
			} else {
				res.Status = "fail"
				res.Error = firstErrorLine(text, err)
			}
		}
		out.ByImpl["rust"] = res
	}

	// 3. C++ consensus conformance (conformance_test + pop_conformance_test)
	{
		confBin := filepath.Join(consensusCppBuild, "conformance_test")
		popBin := filepath.Join(consensusCppBuild, "pop_conformance_test")
		res := ConsensusClientResult{
			Command: filepath.Base(confBin) + " && " + filepath.Base(popBin),
		}
		_, err1 := os.Stat(confBin)
		_, err2 := os.Stat(popBin)
		if err1 != nil || err2 != nil {
			res.Status = "unavailable"
			res.Error = "C++ consensus binaries missing in " + sanitizeHome(consensusCppBuild, home)
		} else {
			raw1, runErr1 := exec.Command(confBin).CombinedOutput()
			raw2, runErr2 := exec.Command(popBin).CombinedOutput()
			if m := reCppChecks.FindStringSubmatch(string(raw1)); len(m) == 3 {
				res.ChecksPassed, _ = strconv.Atoi(m[1])
				res.TestsFailed, _ = strconv.Atoi(m[2])
			}
			if m := reCppPop.FindStringSubmatch(string(raw2)); len(m) == 2 {
				res.PopCases, _ = strconv.Atoi(m[1])
			}
			if runErr1 == nil && runErr2 == nil && res.ChecksPassed > 0 && res.PopCases > 0 && res.TestsFailed == 0 {
				res.Status = "pass"
				res.TestsPassed = 2
			} else {
				res.Status = "fail"
				res.Error = firstErrorLine(string(raw1)+"\n"+string(raw2), errors.Join(runErr1, runErr2))
			}
		}
		out.ByImpl["cpp"] = res
	}

	if out.ByImpl["go"].Status == "pass" && out.ByImpl["rust"].Status == "pass" && out.ByImpl["cpp"].Status == "pass" {
		out.Status = "pass"
	} else {
		out.Status = "partial"
	}
	return out
}

func runMixedQuorumSuite(repoRoot, rustNodeDir, cppNodeBuild string) MixedQuorumSuiteResult {
	res := MixedQuorumSuiteResult{
		RustPQHandshakeV2Status: "unavailable",
		CppPQHandshakeV1Status:  "unavailable",
		CppPQHandshakeV2Status:  "unavailable",
		CppPQHandshakeV2Ready:   false,
		RustPQHandshakeV2Ready:  false,
	}
	cmd := exec.Command("go", "test", "-v", "-count=1", "./conformance/mixed_quorum/...")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off")
	raw, err := cmd.CombinedOutput()
	res.GoTestsPassed = strings.Count(string(raw), "--- PASS:")
	res.GoTestsFailed = strings.Count(string(raw), "--- FAIL:")
	if err == nil && res.GoTestsPassed > 0 && res.GoTestsFailed == 0 {
		res.GoWireBridgeStatus = "pass"
	} else {
		res.GoWireBridgeStatus = "fail"
	}

	// Probe live Rust PQHandshake V2 (0x02 + RFC 5705 TLS channel binding + FINISH + Go vector parity).
	if rustNodeDir != "" {
		if _, err := os.Stat(filepath.Join(rustNodeDir, "Cargo.toml")); err == nil {
			rePassed := regexp.MustCompile(`(\d+)\s+passed;\s+(\d+)\s+failed`)
			libCmd := exec.Command("cargo", "test", "--offline", "--release", "--lib", "pq::tests")
			libCmd.Dir = rustNodeDir
			libOut, libErr := libCmd.CombinedOutput()

			hsCmd := exec.Command("cargo", "test", "--offline", "--release", "--test", "handshake")
			hsCmd.Dir = rustNodeDir
			hsOut, hsErr := hsCmd.CombinedOutput()

			text := string(libOut) + "\n" + string(hsOut)
			for _, m := range rePassed.FindAllStringSubmatch(text, -1) {
				p, _ := strconv.Atoi(m[1])
				f, _ := strconv.Atoi(m[2])
				res.RustPQTestsPassed += p
				res.RustPQTestsFailed += f
			}
			hasV2 := strings.Contains(text, "pq::tests::tls_channel_binding_must_match_on_both_sides ... ok") &&
				strings.Contains(text, "pq::tests::a_corrupted_finish_frame_is_refused ... ok") &&
				strings.Contains(text, "every_byte_the_go_node_produced_is_reproduced_here ... ok")
			if libErr == nil && hsErr == nil && res.RustPQTestsPassed > 0 && res.RustPQTestsFailed == 0 && hasV2 {
				res.RustPQHandshakeV2Status = "pass"
				res.RustPQHandshakeV2Ready = true
			} else if strings.Contains(text, "offline") || strings.Contains(text, "failed to download") {
				res.RustPQHandshakeV2Status = "unavailable"
			} else {
				res.RustPQHandshakeV2Status = "fail"
			}
		}
	}

	// Probe live C++ PQHandshake V2 (pq_handshake_test + pq_vector_test against Go-generated V2 vectors).
	cppPQBin := filepath.Join(cppNodeBuild, "pq_handshake_test")
	cppVecBin := filepath.Join(cppNodeBuild, "pq_vector_test")
	var cppHandOK, cppDevnetStrict, cppVecV2OK bool
	if _, err := os.Stat(cppPQBin); err == nil {
		if out, err := exec.Command(cppPQBin).CombinedOutput(); err == nil && bytes.Contains(out, []byte("PASS")) {
			res.CppPQHandshakeV1Status = "pass"
			cppHandOK = true
			cppDevnetStrict = bytes.Contains(out, []byte("devnet (3) is Profile::StrictPQ"))
		} else {
			res.CppPQHandshakeV1Status = "fail"
		}
	}
	if _, err := os.Stat(cppVecBin); err == nil {
		if out, err := exec.Command(cppVecBin).CombinedOutput(); err == nil &&
			bytes.Contains(out, []byte("V2 FINISH")) &&
			bytes.Contains(out, []byte("all good")) {
			cppVecV2OK = true
		}
	}
	if cppHandOK && cppDevnetStrict && cppVecV2OK {
		res.CppPQHandshakeV2Status = "pass"
		res.CppPQHandshakeV2Ready = true
	} else if res.CppPQHandshakeV1Status != "unavailable" {
		res.CppPQHandshakeV2Status = "fail"
	}

	switch {
	case res.GoWireBridgeStatus == "pass" && res.RustPQHandshakeV2Ready && res.CppPQHandshakeV2Ready:
		res.Note = "Go, Rust (lux-rs/node), and C++ (lux-cpp/node) all pass live PQHandshake V2 (0x02 + RFC 5705 TLS channel binding + 3rd FINISH frame + devnet StrictPQ + Go-generated vector parity); Go node/zap/p2p LXQ\\x01 bridge passes; awaiting full 3-client live daemon mixed-quorum convergence."
	default:
		res.Note = fmt.Sprintf("Go wire bridge=%s; Rust PQHandshake V2 ready=%v (%s); C++ PQHandshake V2 ready=%v (%s).",
			res.GoWireBridgeStatus, res.RustPQHandshakeV2Ready, res.RustPQHandshakeV2Status,
			res.CppPQHandshakeV2Ready, res.CppPQHandshakeV2Status)
	}
	return res
}

func firstErrorLine(output string, err error) string {
	for _, line := range strings.Split(output, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "error:") || strings.Contains(t, "FAIL") {
			return t
		}
	}
	if err != nil {
		return err.Error()
	}
	return "unknown error"
}

func gitCommit(repoRoot string) string {
	out, err := exec.Command("git", "-C", repoRoot, "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func qualifyCells(matrix TargetMatrix, cons ConsensusSuiteResult, chains7, prec DifferentialSuiteResult, mq MixedQuorumSuiteResult) ([]CellQualification, MatrixSummary27) {
	var cells []CellQualification
	summary := MatrixSummary27{Total: len(matrix.Targets)}

	for _, t := range matrix.Targets {
		gates := map[string]string{}
		var gaps []string

		// 1. consensus_corpus
		cStatus := cons.ByImpl[t.Client].Status
		if cStatus == "pass" {
			gates["consensus_corpus"] = "pass"
		} else if cStatus == "unavailable" {
			gates["consensus_corpus"] = "unimplemented"
			gaps = append(gaps, "consensus_corpus: "+cons.ByImpl[t.Client].Error)
		} else {
			gates["consensus_corpus"] = "fail"
			gaps = append(gaps, "consensus_corpus: "+cons.ByImpl[t.Client].Error)
		}

		// 2. chains_7_differential
		chStats := chains7.ByImpl[t.Client]
		switch {
		case chains7.LP10600Compliant:
			gates["chains_7_differential"] = "pass"
		case chStats != nil && chStats.Disagreements > 0:
			gates["chains_7_differential"] = "fail"
			gaps = append(gaps, fmt.Sprintf("chains_7_differential: %d disagreements", chStats.Disagreements))
		case chStats != nil && chStats.VectorsAnswered == chains7.TotalVectors && chStats.FieldsSkipped == 0 && len(chStats.MissingEvaluators) == 0:
			// This client answered all 942 vectors cleanly, but LP-10600 requires >=2 running implementations per field.
			gates["chains_7_differential"] = "partial"
			gaps = append(gaps, fmt.Sprintf("chains_7_differential: LP-10600 blocked by %d uncovered fields on peer clients", chains7.UncoveredFields))
		case chStats != nil && chStats.VectorsAnswered > 0:
			gates["chains_7_differential"] = "partial"
			gaps = append(gaps, fmt.Sprintf("chains_7_differential: answered %d/%d vectors (%d silent, %d missing evaluators)",
				chStats.VectorsAnswered, chains7.TotalVectors, chStats.VectorsSilent, len(chStats.MissingEvaluators)))
		default:
			gates["chains_7_differential"] = "unimplemented"
			gaps = append(gaps, "chains_7_differential: evaluator missing")
		}

		// 3. precompiles_differential
		pStats := prec.ByImpl[t.Client]
		switch {
		case prec.LP10600Compliant:
			gates["precompiles_differential"] = "pass"
		case pStats != nil && pStats.Disagreements > 0:
			gates["precompiles_differential"] = "fail"
			gaps = append(gaps, fmt.Sprintf("precompiles_differential: %d cross-client disagreements", pStats.Disagreements))
		case pStats != nil && pStats.VectorsAnswered == 0:
			gates["precompiles_differential"] = "unimplemented"
			gaps = append(gaps, "precompiles_differential: evaluator missing")
		default:
			gates["precompiles_differential"] = "fail"
			gaps = append(gaps, "precompiles_differential: LP-10600 gate failed")
		}

		// 4. pq_handshake_v2_wire
		switch t.Client {
		case "go":
			if mq.GoWireBridgeStatus == "pass" {
				gates["pq_handshake_v2_wire"] = "pass"
			} else {
				gates["pq_handshake_v2_wire"] = "fail"
				gaps = append(gaps, "pq_handshake_v2_wire: Go wire bridge test failed")
			}
		case "rust":
			if mq.RustPQHandshakeV2Ready {
				gates["pq_handshake_v2_wire"] = "pass"
			} else {
				gates["pq_handshake_v2_wire"] = "fail"
				gaps = append(gaps, "pq_handshake_v2_wire: lux-rs/node PQHandshake V2 live probe failed or unavailable ("+mq.RustPQHandshakeV2Status+")")
			}
		case "cpp":
			if mq.CppPQHandshakeV2Ready {
				gates["pq_handshake_v2_wire"] = "pass"
			} else {
				gates["pq_handshake_v2_wire"] = "fail"
				gaps = append(gaps, "pq_handshake_v2_wire: lux-cpp/node PQHandshake V2 live probe failed or unavailable ("+mq.CppPQHandshakeV2Status+")")
			}
		}

		// 5. mixed_quorum_interop
		if t.Client == "go" && mq.GoWireBridgeStatus == "pass" {
			gates["mixed_quorum_interop"] = "partial"
			gaps = append(gaps, "mixed_quorum_interop: Go wire harness passes; awaiting Rust/C++ daemon wire convergence")
		} else {
			gates["mixed_quorum_interop"] = "unimplemented"
			gaps = append(gaps, "mixed_quorum_interop: main daemon uses incompatible plugin-RPC framing instead of mTLS 1.3 + PQHandshake V2 + node/zap/p2p")
		}

		// 6. hip1482_ha_isolation
		if t.Client == "go" && mq.GoWireBridgeStatus == "pass" {
			gates["hip1482_ha_isolation"] = "pass"
		} else {
			gates["hip1482_ha_isolation"] = "unimplemented"
			gaps = append(gaps, "hip1482_ha_isolation: not yet wired into native "+t.Client+" node daemon")
		}

		// Derive honest overall cell status.
		passed, failed, unimpl := 0, 0, 0
		for _, g := range t.RequiredGates {
			switch gates[g] {
			case "pass":
				passed++
			case "fail":
				failed++
			case "unimplemented":
				unimpl++
			}
		}

		var cellStatus string
		switch {
		case passed == len(t.RequiredGates):
			cellStatus = "pass"
			summary.QualifiedPass++
		case passed == 0 && failed == 0:
			cellStatus = "unimplemented"
			summary.Unimplemented++
		case passed > 0:
			cellStatus = "partial"
			summary.Partial++
		default:
			cellStatus = "fail"
			summary.Fail++
		}

		cells = append(cells, CellQualification{
			ID:              t.ID,
			Client:          t.Client,
			Network:         t.Network,
			Environment:     t.Environment,
			NetworkID:       t.NetworkID,
			EVMChainID:      t.EVMChainID,
			SecurityProfile: t.SecurityProfile,
			Status:          cellStatus,
			Gates:           gates,
			BlockingGaps:    gaps,
		})
	}
	return cells, summary
}

func firstExistingDir(candidates ...string) string {
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if fi, err := os.Stat(c); err == nil && fi.IsDir() {
			return c
		}
	}
	if len(candidates) > 0 {
		return candidates[0]
	}
	return ""
}

func main() {
	home, _ := os.UserHomeDir()
	repoRoot := flag.String("repo", ".", "path to luxfi/node repo root")
	evalRoot := flag.String("eval-root", "", "directory containing built evaluators (defaults to -repo, falls back to ~/work/lux/node)")
	chainsRustDir := flag.String("chains-rust", filepath.Join(home, "work/lux-rs/chains"), "path to external lux-rs/chains")
	chainsCppDir := flag.String("chains-cpp", filepath.Join(home, "work/lux-cpp/chains"), "path to external lux-cpp/chains")
	consensusRustDir := flag.String("consensus-rust", filepath.Join(home, "work/lux/consensus/pkg/rust"), "path to Rust consensus crate")
	consensusCppBuild := flag.String("consensus-cpp-build", "", "path to built C++ consensus test dir")
	rustNodeDir := flag.String("rust-node", filepath.Join(home, "work/lux-rs/node"), "path to lux-rs/node checkout")
	cppNodeBuild := flag.String("cpp-node-build", filepath.Join(home, "work/lux-cpp/node/build"), "path to built lux-cpp/node/build")
	outPath := flag.String("out", "", "write qualification receipt JSON to this file")
	strict := flag.Bool("strict", false, "exit 1 unless all LP-10600 gates and all 27 cells pass")
	flag.Parse()

	absRepo, err := filepath.Abs(*repoRoot)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	evRoot := *evalRoot
	if evRoot == "" {
		if _, err := os.Stat(filepath.Join(absRepo, "conformance/gen/gen")); err == nil {
			evRoot = absRepo
		} else {
			evRoot = filepath.Join(home, "work/lux/node")
		}
	}
	cppConsBuild := *consensusCppBuild
	if cppConsBuild == "" {
		cppConsBuild = firstExistingDir(
			filepath.Join(home, "work/lux-cpp/consensus/build"),
			filepath.Join(home, "work/lux-cpp/node/build/consensus-build"),
		)
	}

	matrixBytes, err := os.ReadFile(filepath.Join(absRepo, "conformance/matrix/targets-27.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "read targets-27.json:", err)
		os.Exit(2)
	}
	var matrix TargetMatrix
	if err := json.Unmarshal(matrixBytes, &matrix); err != nil {
		fmt.Fprintln(os.Stderr, "parse targets-27.json:", err)
		os.Exit(2)
	}

	scenBytes, err := os.ReadFile(filepath.Join(absRepo, "conformance/matrix/mixed-quorum-scenarios.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "read mixed-quorum-scenarios.json:", err)
		os.Exit(2)
	}
	var scenCat ScenarioCatalog
	if err := json.Unmarshal(scenBytes, &scenCat); err != nil {
		fmt.Fprintln(os.Stderr, "parse mixed-quorum-scenarios.json:", err)
		os.Exit(2)
	}

	// 1. Live consensus corpus across Go, Rust, C++
	consRes := runConsensusEvaluators(absRepo, *consensusRustDir, cppConsBuild, home)

	// 2. Live 7-chain differential (P, X, Q, Z, D, F, O)
	chainSpecs := []evalSpec{
		{impl: "go", chain: "ALL", bin: filepath.Join(evRoot, "conformance/gen/gen"), args: []string{"eval"}},
		{impl: "rust", chain: "P", bin: filepath.Join(evRoot, "chains/rust/platformvm/target/release/conformance")},
		{impl: "rust", chain: "X", bin: filepath.Join(evRoot, "chains/rust/xvm/target/release/conformance")},
		{impl: "rust", chain: "Q", bin: filepath.Join(evRoot, "chains/rust/quantumvm/target/release/conformance")},
		{impl: "rust", chain: "Z", bin: filepath.Join(evRoot, "chains/rust/zkvm/target/release/conformance")},
		{impl: "rust", chain: "D", bin: filepath.Join(*chainsRustDir, "dexvm/target/release/conformance")},
		{impl: "rust", chain: "F", bin: filepath.Join(*chainsRustDir, "fhevm/target/release/conformance")},
		{impl: "rust", chain: "O", bin: filepath.Join(evRoot, "chains/rust/oraclevm/target/release/conformance")},
		{impl: "cpp", chain: "P", bin: filepath.Join(evRoot, "chains/cpp/platformvm/build/pvm_conformance")},
		{impl: "cpp", chain: "X", bin: filepath.Join(evRoot, "chains/cpp/xvm/build/xvm_conformance")},
		{impl: "cpp", chain: "Q", bin: filepath.Join(evRoot, "chains/cpp/quantumvm/build/qvm_conformance")},
		{impl: "cpp", chain: "Z", bin: filepath.Join(evRoot, "chains/cpp/zkvm/build/zkvm_conformance")},
		{impl: "cpp", chain: "D", bin: filepath.Join(*chainsCppDir, "dexvm/build/dexvm_conformance")},
		{impl: "cpp", chain: "F", bin: filepath.Join(*chainsCppDir, "fhevm/build/fhevm_conformance")},
		{impl: "cpp", chain: "O", bin: filepath.Join(evRoot, "chains/cpp/oraclevm/build/oraclevm_conformance")},
	}
	chains7Res, err := runLiveDifferential(
		"chain",
		filepath.Join(absRepo, "conformance/corpus/vectors.tsv"),
		filepath.Join(absRepo, "conformance/corpus/expected.tsv"),
		home,
		[]string{"parse", "kind", "id", "syntactic", "exec"},
		chainSpecs,
		true,
	)
	if err != nil {
		fmt.Fprintln(os.Stderr, "chains_7 differential:", err)
		os.Exit(1)
	}

	// 3. Live precompile differential
	precSpecs := []evalSpec{
		{impl: "go", chain: "EVM", bin: filepath.Join(evRoot, "conformance/precompile/precompile"), args: []string{"eval"}},
		{impl: "rust", chain: "EVM", bin: filepath.Join(evRoot, "chains/rust/evm/target/release/conformance")},
		{impl: "cpp", chain: "EVM", bin: filepath.Join(evRoot, "chains/cpp/evm/build/evm_conformance")},
	}
	precRes, err := runLiveDifferential(
		"precompile",
		filepath.Join(absRepo, "conformance/corpus/precompile_vectors.tsv"),
		filepath.Join(absRepo, "conformance/corpus/precompile_expected.tsv"),
		home,
		[]string{"status", "gas", "output"},
		precSpecs,
		false,
	)
	if err != nil {
		fmt.Fprintln(os.Stderr, "precompile differential:", err)
		os.Exit(1)
	}

	// 4. Live mixed-quorum wire bridge & PQHandshake V2 + HIP-1482
	mqRes := runMixedQuorumSuite(absRepo, *rustNodeDir, *cppNodeBuild)

	cells, summary := qualifyCells(matrix, consRes, chains7Res, precRes, mqRes)
	var scens []ScenarioQualification
	for _, sc := range scenCat.Scenarios {
		scens = append(scens, ScenarioQualification{
			ID:              sc.ID,
			Kind:            sc.Kind,
			WireHarnessTest: sc.WireHarnessTest,
			HarnessStatus:   mqRes.GoWireBridgeStatus,
			LiveDaemonReady: false,
			Note:            "Go loopback wire harness executes canonical mTLS 1.3 + PQHandshake V2 + node/zap/p2p LXQ\\x01; awaiting Rust/C++ daemon wire convergence.",
		})
	}

	receipt := QualificationReceipt{
		SchemaVersion: "1.0.0",
		LPContract:    "LP-10600",
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		GitCommit:     gitCommit(absRepo),
		HostOS:        runtime.GOOS,
		HostArch:      runtime.GOARCH,
		LPRules: LPRuleSummary{
			SkippedIsFail:               true,
			MinRunningImplementations:   2,
			RecordingCountsTowardQuorum: false,
			SilenceIsFail:               true,
		},
		Consensus:   consRes,
		Chains7:     chains7Res,
		Precompiles: precRes,
		MixedQuorum: mqRes,
		Summary27:   summary,
		Cells:       cells,
		Scenarios:   scens,
	}

	encoded, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "marshal receipt:", err)
		os.Exit(1)
	}
	encoded = append(encoded, '\n')

	if *outPath != "" {
		if err := os.WriteFile(*outPath, encoded, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write receipt:", err)
			os.Exit(1)
		}
	}

	fmt.Printf("LP-10600 27-Target Conformance Receipt (commit %s)\n", receipt.GitCommit)
	fmt.Printf("  Consensus   : go=%s (%d tests), rust=%s (%d tests), cpp=%s (%d checks + %d PoP)\n",
		consRes.ByImpl["go"].Status, consRes.ByImpl["go"].TestsPassed,
		consRes.ByImpl["rust"].Status, consRes.ByImpl["rust"].TestsPassed,
		consRes.ByImpl["cpp"].Status, consRes.ByImpl["cpp"].ChecksPassed, consRes.ByImpl["cpp"].PopCases)
	fmt.Printf("  7-Chain Diff: %s | agreed=%d/%d | disagreements=%d | uncovered_fields=%d | skipped=%d\n",
		chains7Res.Status, chains7Res.AgreedVectors, chains7Res.TotalVectors,
		chains7Res.DisagreementsTotal, chains7Res.UncoveredFields, chains7Res.SkippedFieldsTotal)
	fmt.Printf("  Precompiles : %s | agreed=%d/%d | disagreements=%d | uncovered_fields=%d | skipped=%d\n",
		precRes.Status, precRes.AgreedVectors, precRes.TotalVectors,
		precRes.DisagreementsTotal, precRes.UncoveredFields, precRes.SkippedFieldsTotal)
	fmt.Printf("  Mixed-Quorum: go_bridge=%s (%d tests) | rust_v2=%v (%d tests) | cpp_v2=%v (%s)\n",
		mqRes.GoWireBridgeStatus, mqRes.GoTestsPassed,
		mqRes.RustPQHandshakeV2Ready, mqRes.RustPQTestsPassed,
		mqRes.CppPQHandshakeV2Ready, mqRes.CppPQHandshakeV2Status)
	fmt.Printf("  27 Targets  : pass=%d partial=%d fail=%d unimplemented=%d (total=%d)\n",
		summary.QualifiedPass, summary.Partial, summary.Fail, summary.Unimplemented, summary.Total)

	if *strict && (summary.QualifiedPass != summary.Total || !chains7Res.LP10600Compliant || !precRes.LP10600Compliant) {
		os.Exit(1)
	}
}
