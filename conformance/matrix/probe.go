// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

package main

import (
	"bytes"
	"context"
	"debug/elf"
	"debug/macho"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// BinaryStatus reports the outcome of inspecting a client executable.
type BinaryStatus string

const (
	BinaryFound    BinaryStatus = "FOUND"
	BinaryNotFound BinaryStatus = "NOT_FOUND"
	BinaryCrashed  BinaryStatus = "CRASHED"
)

// BinaryProbe captures non-sensitive metadata from inspecting a client binary.
type BinaryProbe struct {
	Client          ClientKind   `json:"client"`
	Language        string       `json:"language"`
	Status          BinaryStatus `json:"status"`
	DisplayPath     string       `json:"path,omitempty"`
	Version         string       `json:"version,omitempty"`
	Arch            string       `json:"arch,omitempty"`
	EmbeddedChain   *bool        `json:"embedded_chain,omitempty"`
	SupportsNetFlag bool         `json:"supports_network_flag,omitempty"`
	SupportsGenesis bool         `json:"supports_genesis_flag,omitempty"`
	Error           string       `json:"error,omitempty"`
}

// RPCProbe captures live JSON-RPC verification results for one cell.
type RPCProbe struct {
	Endpoint           string `json:"endpoint,omitempty"`
	Status             string `json:"status"` // NOT_CONFIGURED | REACHABLE | UNREACHABLE | MISMATCH
	ObservedChainID    uint64 `json:"observed_chain_id,omitempty"`
	ObservedBlock0Hash string `json:"observed_block0_hash,omitempty"`
	ObservedBlock0Root string `json:"observed_block0_state_root,omitempty"`
	ObservedTipHeight  uint64 `json:"observed_tip_height,omitempty"`
	ObservedPeerCount  *int64 `json:"observed_peer_count,omitempty"`
	AdminDisabled      *bool  `json:"admin_disabled,omitempty"`
	DebugDisabled      *bool  `json:"debug_disabled,omitempty"`
	Error              string `json:"error,omitempty"`
}

// CellResult is the honest machine-readable receipt for one cell of the
// 27-cell matrix ({luxd, hanzod, zood} x {lux, hanzo, zoo} x {mainnet, testnet, devnet}).
type CellResult struct {
	CellKey           string        `json:"cell_key"`
	Client            ClientKind    `json:"client"`
	Language          string        `json:"language"`
	Family            NetworkFamily `json:"network_family"`
	Environment       Environment   `json:"environment"`
	ExpectedNetworkID uint32        `json:"expected_network_id"`
	ExpectedChainID   uint64        `json:"expected_evm_chain_id"`
	SigningDomainTag  string        `json:"signing_domain_tag"`
	BinaryStatus      BinaryStatus  `json:"binary_status"`
	BinaryVersion     string        `json:"binary_version,omitempty"`
	BinaryArch        string        `json:"binary_arch,omitempty"`
	CLISupport        string        `json:"cli_support"` // SUPPORTED | NOT_IMPLEMENTED | CRASHED | UNAVAILABLE
	RPC               RPCProbe      `json:"rpc"`
	CrossClientParity string        `json:"cross_client_parity"` // MATCH | MISMATCH | SINGLE_CLIENT | NOT_APPLICABLE
	Verdict           Verdict       `json:"verdict"`
	Reason            string        `json:"reason"`
	DurationMs        int64         `json:"duration_ms"`
}

// CrossClientParityGroup records block 0 and common-height state-root parity
// across all live clients answering a given (family, env).
type CrossClientParityGroup struct {
	EnvironmentKey   string       `json:"environment_key"`
	LiveClients      []ClientKind `json:"live_clients"`
	CommonHeight     uint64       `json:"common_height"`
	Block0HashAgree  bool         `json:"block0_hash_agree"`
	Block0RootAgree  bool         `json:"block0_state_root_agree"`
	CommonBlockAgree bool         `json:"common_block_agree"`
	Verdict          Verdict      `json:"verdict"`
	Disagreements    []string     `json:"disagreements,omitempty"`
}

// ProbeOptions configures binary and live RPC probing.
type ProbeOptions struct {
	LuxdPath         string
	HanzodPath       string
	ZoodPath         string
	RPCMap           map[string]string // "<client>/<family>/<env>" -> HTTP JSON-RPC URL
	Timeout          time.Duration
	RejectPrivateIPs bool
}

// SanitizeDisplayPath strips local user home prefixes so emitted public
// receipts never expose local usernames.
func SanitizeDisplayPath(p string) string {
	if p == "" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" && strings.HasPrefix(p, home) {
		return "$HOME" + strings.TrimPrefix(p, home)
	}
	return filepath.Base(p)
}

// IsPrivateOrRFC1918Endpoint reports whether rawURL targets an RFC 1918 LAN IP,
// CGNAT address, link-local address, or internal hostname. Loopback
// (127.0.0.1 / ::1 / localhost) and RFC 5737 documentation blocks
// (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are explicitly permitted.
func IsPrivateOrRFC1918Endpoint(rawURL string) (bool, string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" {
		return false, ""
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return false, ""
		}
		if ip4 := ip.To4(); ip4 != nil {
			// Allow RFC 5737 test-net ranges explicitly.
			if (ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 2) ||
				(ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100) ||
				(ip4[0] == 203 && ip4[1] == 0 && ip4[2] == 113) {
				return false, ""
			}
			// Reject RFC 1918, RFC 6598 shared-address space, and RFC 3927 link-local.
			if ip4[0] == 10 ||
				(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
				(ip4[0] == 192 && ip4[1] == 168) ||
				(ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) ||
				(ip4[0] == 169 && ip4[1] == 254) {
				return true, fmt.Sprintf("private/non-public IPv4 address %s", ip4.String())
			}
		} else if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return true, fmt.Sprintf("private IPv6 address %s", ip.String())
		}
		return false, ""
	}
	for _, suffix := range []string{".local", ".lan", ".internal", ".corp", ".home", ".arpa"} {
		if strings.HasSuffix(host, suffix) {
			return true, fmt.Sprintf("private hostname suffix %s", suffix)
		}
	}
	return false, ""
}

// ResolveBinary resolves an explicit path, an environment variable, or PATH.
func ResolveBinary(explicit, envVar, defaultName string) string {
	if explicit != "" {
		return explicit
	}
	if envVar != "" {
		if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
			return v
		}
	}
	if p, err := exec.LookPath(defaultName); err == nil {
		return p
	}
	return ""
}

// detectBinaryArch inspects Mach-O or ELF headers without invoking external tools.
func detectBinaryArch(path string) string {
	if mf, err := macho.Open(path); err == nil {
		defer mf.Close()
		return "darwin/" + strings.ToLower(strings.TrimPrefix(mf.Cpu.String(), "Cpu"))
	}
	if ef, err := elf.Open(path); err == nil {
		defer ef.Close()
		return "linux/" + strings.ToLower(strings.TrimPrefix(ef.Machine.String(), "EM_"))
	}
	return "unknown"
}

func runBounded(timeout time.Duration, bin string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	}
	return strings.TrimSpace(string(out)), code, err
}

// ProbeBinary inspects a single client executable safely without launching a daemon.
func ProbeBinary(meta ClientMeta, path string, timeout time.Duration) BinaryProbe {
	p := BinaryProbe{
		Client:   meta.Kind,
		Language: meta.Language,
		Status:   BinaryNotFound,
	}
	if path == "" {
		return p
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		p.Error = fmt.Sprintf("binary not accessible: %v", err)
		return p
	}
	p.Status = BinaryFound
	p.DisplayPath = SanitizeDisplayPath(path)
	p.Arch = detectBinaryArch(path)

	verOut, _, verErr := runBounded(timeout, path, "--version")
	if strings.Contains(verOut, "panic:") || strings.Contains(verOut, "SIGSEGV") || strings.Contains(verOut, "fatal error:") {
		p.Status = BinaryCrashed
		p.Error = extractCrashSummary(verOut)
		return p
	}
	if verErr == nil && verOut != "" {
		p.Version = firstNonEmptyLine(verOut)
	}

	switch meta.Kind {
	case ClientLuxd:
		helpOut, _, _ := runBounded(timeout, path, "--help")
		if strings.Contains(helpOut, "panic:") {
			p.Status = BinaryCrashed
			p.Error = extractCrashSummary(helpOut)
			return p
		}
		p.SupportsNetFlag = strings.Contains(helpOut, "--network-id") || strings.Contains(helpOut, "--network")
		p.SupportsGenesis = strings.Contains(helpOut, "--genesis-file") || strings.Contains(helpOut, "--genesis")
	case ClientHanzod:
		// Safely probe the `chain --help` subcommand without starting the daemon.
		chainOut, chainCode, _ := runBounded(timeout, path, "chain", "--help")
		if strings.Contains(chainOut, "panic:") {
			p.Status = BinaryCrashed
			p.Error = extractCrashSummary(chainOut)
			return p
		}
		embedded := chainCode == 0 && !strings.Contains(chainOut, "requires `--features embedded-chain`")
		p.EmbeddedChain = &embedded
		p.SupportsNetFlag = embedded && strings.Contains(chainOut, "--network")
		p.SupportsGenesis = embedded && strings.Contains(chainOut, "--genesis")
		if !embedded && chainOut != "" {
			p.Error = firstNonEmptyLine(chainOut)
		}
	case ClientZood:
		helpOut, _, _ := runBounded(timeout, path, "--help")
		if strings.Contains(helpOut, "panic:") {
			p.Status = BinaryCrashed
			p.Error = extractCrashSummary(helpOut)
			return p
		}
		p.SupportsNetFlag = strings.Contains(helpOut, "--network")
		p.SupportsGenesis = strings.Contains(helpOut, "--import-chain-data") || strings.Contains(helpOut, "--genesis")
	}
	return p
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			if len(line) > 140 {
				return line[:140] + "..."
			}
			return line
		}
	}
	return ""
}

func extractCrashSummary(out string) string {
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "panic:") || strings.HasPrefix(t, "fatal error:") {
			if len(t) > 140 {
				return t[:140] + "..."
			}
			return t
		}
	}
	return firstNonEmptyLine(out)
}

// clientSupportsFamily reports whether a client natively targets a network family,
// and the exact reason when it does not.
func clientSupportsFamily(bp BinaryProbe, fam NetworkFamily) (supported bool, cliLabel string, reason string) {
	switch bp.Client {
	case ClientLuxd:
		if bp.Status == BinaryCrashed {
			return false, "CRASHED", "luxd binary crashed: " + bp.Error
		}
		if fam == FamilyLux {
			if bp.Status == BinaryFound && bp.SupportsNetFlag {
				return true, "SUPPORTED", fmt.Sprintf("luxd (%s, %s) supports --network-id for lux", bp.Version, bp.Arch)
			}
			if bp.Status == BinaryFound {
				return true, "SUPPORTED", fmt.Sprintf("luxd (%s, %s) found", bp.Version, bp.Arch)
			}
			return true, "UNAVAILABLE", "luxd binary not found on PATH/--luxd"
		}
		// luxd (Go) can host sovereign L1 chains via --genesis-file / chain plugins,
		// not as a built-in standalone Hanzo/Zoo genesis without explicit chain configuration.
		if bp.Status == BinaryFound && bp.SupportsGenesis {
			return true, "SUPPORTED", fmt.Sprintf("luxd (%s) supports sovereign %s chain via --genesis-file/--track-chain-ids", bp.Version, fam)
		}
		return false, "NOT_IMPLEMENTED", fmt.Sprintf("luxd does not natively embed standalone %s chain without --genesis-file", fam)

	case ClientHanzod:
		if bp.Status == BinaryCrashed {
			return false, "CRASHED", "hanzod binary crashed: " + bp.Error
		}
		if fam != FamilyHanzo {
			return false, "NOT_IMPLEMENTED", fmt.Sprintf("hanzod (Rust) targets hanzo family only; %s is not implemented", fam)
		}
		if bp.Status == BinaryNotFound {
			return true, "UNAVAILABLE", "hanzod binary not found on PATH/--hanzod"
		}
		if bp.EmbeddedChain != nil && !*bp.EmbeddedChain {
			msg := "hanzod built without --features embedded-chain"
			if bp.Error != "" {
				msg = bp.Error
			}
			return false, "NOT_IMPLEMENTED", msg
		}
		return true, "SUPPORTED", fmt.Sprintf("hanzod (%s, %s) compiled with embedded hanzo-chain", bp.Version, bp.Arch)

	case ClientZood:
		if bp.Status == BinaryCrashed {
			return false, "CRASHED", "zood binary crashed: " + bp.Error
		}
		if fam != FamilyZoo {
			return false, "NOT_IMPLEMENTED", fmt.Sprintf("zood (C++) targets zoo family only; %s is not implemented", fam)
		}
		if bp.Status == BinaryNotFound {
			return true, "UNAVAILABLE", "zood binary not found on PATH/--zood"
		}
		return true, "SUPPORTED", fmt.Sprintf("zood (%s, %s) supports zoo family", bp.Version, bp.Arch)
	}
	return false, "NOT_IMPLEMENTED", "unknown client"
}

type jsonRPCReq struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
}

type jsonRPCResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type rpcBlock struct {
	Number    string `json:"number"`
	Hash      string `json:"hash"`
	StateRoot string `json:"stateRoot"`
}

func callJSONRPC(ctx context.Context, client *http.Client, endpoint, method string, params []any) (*jsonRPCResp, int, error) {
	if params == nil {
		params = []any{}
	}
	payload, err := json.Marshal(jsonRPCReq{
		JSONRPC: "2.0",
		ID:      1,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out jsonRPCResp
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("decode JSON-RPC %s: %w", method, err)
	}
	return &out, resp.StatusCode, nil
}

func parseHexUint64(s string) (uint64, error) {
	s = strings.TrimSpace(strings.Trim(s, `"`))
	if !strings.HasPrefix(s, "0x") && !strings.HasPrefix(s, "0X") {
		return strconv.ParseUint(s, 10, 64)
	}
	return strconv.ParseUint(s[2:], 16, 64)
}

func probeLiveRPC(endpoint string, env EnvSpec, timeout time.Duration, rejectPrivate bool) (RPCProbe, Verdict, string) {
	rp := RPCProbe{
		Endpoint: endpoint,
		Status:   "UNREACHABLE",
	}
	if rejectPrivate {
		if isPriv, why := IsPrivateOrRFC1918Endpoint(endpoint); isPriv {
			rp.Status = "MISMATCH"
			rp.Error = "blocked by --reject-private-ips: " + why
			return rp, VerdictFail, rp.Error
		}
	}

	httpClient := &http.Client{Timeout: timeout}
	ctx, cancel := context.WithTimeout(context.Background(), timeout*3)
	defer cancel()

	// 1. eth_chainId
	chainResp, _, err := callJSONRPC(ctx, httpClient, endpoint, "eth_chainId", nil)
	if err != nil {
		rp.Error = fmt.Sprintf("eth_chainId unreachable: %v", err)
		return rp, VerdictUnavailable, rp.Error
	}
	if chainResp.Error != nil {
		rp.Status = "MISMATCH"
		rp.Error = fmt.Sprintf("eth_chainId error %d: %s", chainResp.Error.Code, chainResp.Error.Message)
		return rp, VerdictFail, rp.Error
	}
	cid, err := parseHexUint64(string(chainResp.Result))
	if err != nil {
		rp.Status = "MISMATCH"
		rp.Error = fmt.Sprintf("invalid eth_chainId %q: %v", string(chainResp.Result), err)
		return rp, VerdictFail, rp.Error
	}
	rp.ObservedChainID = cid
	rp.Status = "REACHABLE"

	if cid != env.EVMChainID {
		rp.Status = "MISMATCH"
		rp.Error = fmt.Sprintf("eth_chainId mismatch: got %d (0x%x), want %d (0x%x)", cid, cid, env.EVMChainID, env.EVMChainID)
		return rp, VerdictFail, rp.Error
	}

	// 2. eth_getBlockByNumber("0x0", false)
	b0Resp, _, err := callJSONRPC(ctx, httpClient, endpoint, "eth_getBlockByNumber", []any{"0x0", false})
	if err != nil || b0Resp.Error != nil {
		rp.Status = "MISMATCH"
		rp.Error = fmt.Sprintf("eth_getBlockByNumber(0x0) failed: err=%v rpcErr=%v", err, b0Resp.Error)
		return rp, VerdictFail, rp.Error
	}
	var b0 rpcBlock
	if err := json.Unmarshal(b0Resp.Result, &b0); err != nil || b0.Hash == "" {
		rp.Status = "MISMATCH"
		rp.Error = fmt.Sprintf("invalid genesis block 0 response: %s", string(b0Resp.Result))
		return rp, VerdictFail, rp.Error
	}
	rp.ObservedBlock0Hash = strings.ToLower(b0.Hash)
	rp.ObservedBlock0Root = strings.ToLower(b0.StateRoot)

	if env.ExpectedGenesisBlock0 != "" && !strings.EqualFold(b0.Hash, env.ExpectedGenesisBlock0) {
		rp.Status = "MISMATCH"
		rp.Error = fmt.Sprintf("genesis block 0 hash mismatch: got %s, want %s", b0.Hash, env.ExpectedGenesisBlock0)
		return rp, VerdictFail, rp.Error
	}
	if env.ExpectedGenesisRoot != "" && !strings.EqualFold(b0.StateRoot, env.ExpectedGenesisRoot) {
		rp.Status = "MISMATCH"
		rp.Error = fmt.Sprintf("genesis block 0 stateRoot mismatch: got %s, want %s", b0.StateRoot, env.ExpectedGenesisRoot)
		return rp, VerdictFail, rp.Error
	}

	// 3. eth_blockNumber
	if tipResp, _, err := callJSONRPC(ctx, httpClient, endpoint, "eth_blockNumber", nil); err == nil && tipResp.Error == nil {
		if h, err := parseHexUint64(string(tipResp.Result)); err == nil {
			rp.ObservedTipHeight = h
		}
	}

	// 4. net_peerCount (best-effort health signal)
	if peerResp, _, err := callJSONRPC(ctx, httpClient, endpoint, "net_peerCount", nil); err == nil && peerResp.Error == nil {
		if n, err := parseHexUint64(string(peerResp.Result)); err == nil {
			ni := int64(n)
			rp.ObservedPeerCount = &ni
		}
	}

	// 5. Hardening checks (matching zooai/node/test/accept.py): admin_* and debug_* off.
	if admResp, _, err := callJSONRPC(ctx, httpClient, endpoint, "admin_importChain", []any{"/nonexistent"}); err == nil {
		off := admResp.Error != nil && admResp.Error.Code == -32601
		rp.AdminDisabled = &off
	}
	if dbgResp, _, err := callJSONRPC(ctx, httpClient, endpoint, "debug_traceTransaction", []any{"0x" + strings.Repeat("00", 32)}); err == nil {
		off := dbgResp.Error != nil && dbgResp.Error.Code == -32601
		rp.DebugDisabled = &off
	}

	return rp, VerdictPass, fmt.Sprintf("live RPC verified: eth_chainId=%d block0=%s tip=%d",
		cid, shortHex(rp.ObservedBlock0Hash), rp.ObservedTipHeight)
}

func shortHex(h string) string {
	if len(h) <= 14 {
		return h
	}
	return h[:14] + "..."
}

// ProbeMatrix executes the full 27-cell client capability, binary, live RPC,
// and cross-client block/state-root parity probe.
func ProbeMatrix(envs []EnvSpec, opts ProbeOptions) ([]BinaryProbe, []CellResult, []CrossClientParityGroup) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	clients := CanonicalClients()
	binPaths := map[ClientKind]string{
		ClientLuxd:   ResolveBinary(opts.LuxdPath, "LUXD_BIN", "luxd"),
		ClientHanzod: ResolveBinary(opts.HanzodPath, "HANZOD_BIN", "hanzod"),
		ClientZood:   ResolveBinary(opts.ZoodPath, "ZOOD_BIN", "zood"),
	}

	binProbes := make([]BinaryProbe, 0, len(clients))
	binByClient := make(map[ClientKind]BinaryProbe, len(clients))
	for _, c := range clients {
		bp := ProbeBinary(c, binPaths[c.Kind], timeout)
		binProbes = append(binProbes, bp)
		binByClient[c.Kind] = bp
	}

	cells := make([]CellResult, 0, len(clients)*len(envs))
	for _, c := range clients {
		bp := binByClient[c.Kind]
		for _, env := range envs {
			start := time.Now()
			key := CellKey(c.Kind, env.Family, env.Environment)
			supported, cliLabel, cliReason := clientSupportsFamily(bp, env.Family)

			cell := CellResult{
				CellKey:           key,
				Client:            c.Kind,
				Language:          c.Language,
				Family:            env.Family,
				Environment:       env.Environment,
				ExpectedNetworkID: env.NetworkID,
				ExpectedChainID:   env.EVMChainID,
				SigningDomainTag:  env.SigningDomainTag,
				BinaryStatus:      bp.Status,
				BinaryVersion:     bp.Version,
				BinaryArch:        bp.Arch,
				CLISupport:        cliLabel,
				RPC:               RPCProbe{Status: "NOT_CONFIGURED"},
				CrossClientParity: "NOT_APPLICABLE",
			}

			endpoint := ""
			if opts.RPCMap != nil {
				endpoint = strings.TrimSpace(opts.RPCMap[key])
			}

			if endpoint != "" {
				rp, rpcVerdict, rpcReason := probeLiveRPC(endpoint, env, timeout, opts.RejectPrivateIPs)
				cell.RPC = rp
				cell.Verdict = rpcVerdict
				cell.Reason = rpcReason
			} else {
				switch {
				case bp.Status == BinaryCrashed:
					cell.Verdict = VerdictFail
					cell.Reason = cliReason
				case !supported:
					cell.Verdict = VerdictNotImplemented
					cell.Reason = cliReason
				case bp.Status == BinaryFound:
					// Honest non-faked verdict: binary capability was verified,
					// but no live RPC endpoint was supplied to prove chainId/block0/state parity.
					cell.Verdict = VerdictUnavailable
					cell.Reason = cliReason + "; live RPC not configured in --rpc-map"
				default:
					cell.Verdict = VerdictUnavailable
					cell.Reason = cliReason + "; live RPC not configured in --rpc-map"
				}
			}
			cell.DurationMs = time.Since(start).Milliseconds()
			cells = append(cells, cell)
		}
	}

	parityGroups := reconcileCrossClientParity(envs, cells, timeout)
	return binProbes, cells, parityGroups
}

// reconcileCrossClientParity compares genesis block 0 and common-height
// block/state roots across all live clients answering the same (family, env).
func reconcileCrossClientParity(envs []EnvSpec, cells []CellResult, timeout time.Duration) []CrossClientParityGroup {
	httpClient := &http.Client{Timeout: timeout}
	var groups []CrossClientParityGroup

	for _, env := range envs {
		var idxs []int
		for i := range cells {
			if cells[i].Family == env.Family && cells[i].Environment == env.Environment && cells[i].RPC.Status == "REACHABLE" {
				idxs = append(idxs, i)
			}
		}
		if len(idxs) == 0 {
			continue
		}
		if len(idxs) == 1 {
			cells[idxs[0]].CrossClientParity = "SINGLE_CLIENT"
			groups = append(groups, CrossClientParityGroup{
				EnvironmentKey:   env.Key(),
				LiveClients:      []ClientKind{cells[idxs[0]].Client},
				CommonHeight:     cells[idxs[0]].RPC.ObservedTipHeight,
				Block0HashAgree:  true,
				Block0RootAgree:  true,
				CommonBlockAgree: true,
				Verdict:          VerdictPass,
			})
			continue
		}

		g := CrossClientParityGroup{
			EnvironmentKey:   env.Key(),
			Block0HashAgree:  true,
			Block0RootAgree:  true,
			CommonBlockAgree: true,
			Verdict:          VerdictPass,
		}
		minTip := cells[idxs[0]].RPC.ObservedTipHeight
		refHash0 := cells[idxs[0]].RPC.ObservedBlock0Hash
		refRoot0 := cells[idxs[0]].RPC.ObservedBlock0Root
		refClient := cells[idxs[0]].Client

		for _, idx := range idxs {
			g.LiveClients = append(g.LiveClients, cells[idx].Client)
			if cells[idx].RPC.ObservedTipHeight < minTip {
				minTip = cells[idx].RPC.ObservedTipHeight
			}
			if cells[idx].RPC.ObservedBlock0Hash != refHash0 {
				g.Block0HashAgree = false
				g.Disagreements = append(g.Disagreements, fmt.Sprintf("block0.hash %s=%s vs %s=%s",
					refClient, refHash0, cells[idx].Client, cells[idx].RPC.ObservedBlock0Hash))
			}
			if cells[idx].RPC.ObservedBlock0Root != refRoot0 {
				g.Block0RootAgree = false
				g.Disagreements = append(g.Disagreements, fmt.Sprintf("block0.stateRoot %s=%s vs %s=%s",
					refClient, refRoot0, cells[idx].Client, cells[idx].RPC.ObservedBlock0Root))
			}
		}
		g.CommonHeight = minTip

		// Compare common height block hash + stateRoot when tip > 0.
		if minTip > 0 {
			hexH := fmt.Sprintf("0x%x", minTip)
			var refBlk rpcBlock
			var refSet bool
			for _, idx := range idxs {
				ctx, cancel := context.WithTimeout(context.Background(), timeout)
				resp, _, err := callJSONRPC(ctx, httpClient, cells[idx].RPC.Endpoint, "eth_getBlockByNumber", []any{hexH, false})
				cancel()
				if err != nil || resp.Error != nil {
					g.CommonBlockAgree = false
					g.Disagreements = append(g.Disagreements, fmt.Sprintf("height %d fetch failed on %s", minTip, cells[idx].Client))
					continue
				}
				var blk rpcBlock
				if err := json.Unmarshal(resp.Result, &blk); err != nil {
					g.CommonBlockAgree = false
					g.Disagreements = append(g.Disagreements, fmt.Sprintf("height %d decode failed on %s", minTip, cells[idx].Client))
					continue
				}
				if !refSet {
					refBlk = blk
					refSet = true
				} else {
					if !strings.EqualFold(blk.Hash, refBlk.Hash) {
						g.CommonBlockAgree = false
						g.Disagreements = append(g.Disagreements, fmt.Sprintf("block %d hash %s=%s vs %s=%s",
							minTip, refClient, refBlk.Hash, cells[idx].Client, blk.Hash))
					}
					if !strings.EqualFold(blk.StateRoot, refBlk.StateRoot) {
						g.CommonBlockAgree = false
						g.Disagreements = append(g.Disagreements, fmt.Sprintf("block %d stateRoot %s=%s vs %s=%s",
							minTip, refClient, refBlk.StateRoot, cells[idx].Client, blk.StateRoot))
					}
				}
			}
		}

		if !g.Block0HashAgree || !g.Block0RootAgree || !g.CommonBlockAgree {
			g.Verdict = VerdictFail
			diag := strings.Join(g.Disagreements, "; ")
			for _, idx := range idxs {
				cells[idx].CrossClientParity = "MISMATCH"
				cells[idx].Verdict = VerdictFail
				cells[idx].Reason = "cross-client divergence: " + diag
			}
		} else {
			for _, idx := range idxs {
				cells[idx].CrossClientParity = "MATCH"
			}
		}
		groups = append(groups, g)
	}
	return groups
}
