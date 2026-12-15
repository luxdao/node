# Unified 27-Cell Cross-Client Conformance & Mixed-Client Interop Harness

Public, deterministic verification harness for the 27-cell client/network matrix:

- **Clients (3):** `luxd` (Go), `hanzod` (Rust), `zood` (C++)
- **Network families (3):** `lux`, `hanzo`, `zoo`
- **Environments (3):** `mainnet`, `testnet`, `devnet`

Every cell reports an honest 4-state verdict backed by execution receipts:
`PASS` · `FAIL` · `NOT_IMPLEMENTED` · `UNAVAILABLE`. A cell is never reported
`PASS` without actual verification receipts.

## What it verifies

1. **Canonical 9-environment registry & signing-domain isolation (`registry.go`)**
   - Verifies 9 distinct `(network_family, environment, network_id, evm_chain_id, signing_domain_tag)` entries cross-checked against LP-018 (`github.com/luxfi/genesis/configs`).
   - Asserts zero collisions across network IDs, EVM chain IDs, signing domain tags, Keccak-256 domain hashes, and all 72 ordered cross-domain preimage pairs.
2. **27-cell client capability, binary & live RPC matrix (`probe.go`)**
   - Inspects `--luxd`, `--hanzod`, `--zood` (or `$LUXD_BIN` / `$HANZOD_BIN` / `$ZOOD_BIN` / `PATH`) for version, Mach-O/ELF arch, CLI flag support, and crash/panic regressions.
   - Probes live JSON-RPC endpoints supplied via `--rpc-map` (or `$CONFORMANCE_RPC_MAP`) for `eth_chainId`, genesis block 0 hash/stateRoot, `eth_blockNumber`, `net_peerCount`, admin/debug hardening, and cross-client block/state-root equality across clients serving the same environment.
   - Enforces public endpoint hygiene (`--reject-private-ips=true` by default; loopback `127.0.0.1`/`localhost` and RFC 5737 test ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` are permitted).
3. **Cross-client cryptographic, envelope & anti-equivocation invariants (`crypto.go`)**
   - Keccak-256 KAT and length-framed domain-separated preimages.
   - Quasar cSHAKE256/TupleHash256 `ComputeRoundDigest` isolation across all 9 environments.
   - FIPS 204 `ML-DSA-65` deterministic signing, 1-bit tamper rejection, and 72/72 cross-domain replay rejections.
   - RFC-6962 weighted validator-set Merkle root (`BuildWeightedValidatorSet`, `VerifyWeightedInclusion`), odd-leaf promotion, epoch/count binding, and fail-closed duplicate-ID/duplicate-key/zero-weight guards.
   - `hanzo-receipt-v1` Ed25519 compute receipt envelope verification and cross-network replay rejection.
   - Durable `vote-guard` (`LUXVGUARD` v2) crash-safe height binding, monotonic `finalizedThrough` non-regression, and CRC fail-closed corruption rejection across 9 isolated network/chain directories.
4. **Mixed-client consensus & migration qualification (`interop.go`)**
   - `interop.mixed_quorum_finality`: mixed Go/Rust/C++ ML-DSA-65 weighted quorum + live multi-client RPC parity check.
   - `interop.cross_client_snapshot_restore`: deterministic vote-guard floor & slot handoff across client migration (+ optional `--snapshot-hook`).
   - `interop.byzantine_partition_fault`: 1/3 Byzantine equivocation refusal, minority-partition stall, and post-restart durable lock (+ optional `--partition-hook`).
   - `interop.simultaneous_9env_isolation`: concurrent 9-environment storage, domain, and floor isolation.
5. **Machine-readable receipts (`report.go`)**
   - Emits `conformance-receipt.json` (`lux.conformance.matrix.v1`) and `conformance-receipt.md` for native CI/CD.

## Usage

```bash
# Run self-tests (requires no live nodes)
make matrix-test

# Run live binary probe and emit receipts
GOWORK=off go run ./conformance/matrix \
  --out-dir /tmp/conformance-out \
  --print-md

# Probe explicit binaries and live localhost/RFC-5737 RPC endpoints
GOWORK=off go run ./conformance/matrix \
  --luxd /path/to/luxd \
  --hanzod /path/to/hanzod \
  --zood /path/to/zood \
  --rpc-map '{"luxd/lux/mainnet":"http://127.0.0.1:9630/v1/bc/C/rpc"}' \
  --out-dir /tmp/conformance-out
```
