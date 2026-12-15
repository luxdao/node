# Cross-Client Validator-Mesh Wire Convergence Spec (`Go ↔ Rust ↔ C++`)

This document is the byte-exact wire audit between Go `luxfi/node` (canonical production wire, `v1.37.19`), Rust `lux-rs/node`, and C++ `lux-cpp/node`, plus the exact convergence diffs required to merge `lux-join` into the main Rust (`luxd`) and C++ (`noded`) validator loops so heterogeneous 4-validator quorums (`2G+1R+1C`, `1G+2R+1C`, `1G+1R+2C`) run natively over one wire.

## 1. Byte-Level Wire Audit Matrix

| Layer | Go `luxfi/node` (Canonical) | Rust `lux-rs/node` (`luxd` vs `lux-join`) | C++ `lux-cpp/node` (`noded` vs `lux-join`) | Status / Exact Divergence |
|---|---|---|---|---|
| **1. Transport** | TCP + **mTLS 1.3 only** (`MinVersion = MaxVersion = VersionTLS13`, `CurvePreferences = [X25519MLKEM768]`, `RequireAnyClientCert`, classical ECDSA P-256 / RSA cert) (`mesh/peer/tls_config.go`) | **`luxd` (`src/host.rs`)**: plain TCP (no TLS 1.3). **`lux-join` (`src/luxd.rs`)**: mTLS 1.3 (`X25519MLKEM768` via `rustls` + `aws-lc-rs`, P-256 cert) | **`noded` (`src/mesh.cpp`)**: plain TCP (no TLS 1.3). **`lux-join` (`src/peer_tls.cpp`)**: mTLS 1.3 (`X25519MLKEM768` via OpenSSL, P-256 cert) | `luxd` and `noded` must adopt `peer_tls` / `luxd::Peer::connect` mTLS 1.3 for both dial and accept. |
| **2. App-Layer PQ Handshake** | **PQHandshake V2 (`0x02`)** over TLS 1.3 on **all StrictPQ profiles** (Mainnet `1`, Testnet `2`, **Devnet `3` since `genesis v1.16.27` commit `8dcc494`**, Localnet `1337`): 3 frames (`INIT → RESP → FINISH`), `[4B BE bodyLen]` (excludes header, cap 16 KiB). Every ML-DSA-65 signature binds the 32-byte RFC 5705 TLS exporter (`ExportKeyingMaterial("EXPERIMENTAL lux pq handshake v2", nil, 32)`) appended as `u32BE(len) \|\| channel` (`mesh/peer/handshake.go`, `pq_frame.go`, `peer.go:371-470`). Contexts: `NODE_PQ_HANDSHAKE_V2/{initiator,responder,finish}`. Peer NodeID switches to `SHAKE256("NODE_ID_V1" \|\| chainID \|\| 0x42 \|\| mldsaPub)[:20]`. | **`luxd` (`src/pq.rs`)**: **V1 (`0x01`)** only (2 frames `INIT → RESP`, no `FINISH`, no RFC 5705 TLS exporter binding, contexts `NODE_PQ_HANDSHAKE_V1/{initiator,responder}`) over plain TCP. **`lux-join` (`src/luxd.rs`)**: **omits PQHandshake entirely** (sends p2p `Handshake(0x04)` directly after TLS → Go rejects with `ErrHandshakeBadVersion`). | **`noded` (`src/pq_handshake.cpp`)**: **V1 (`0x01`)** only (2 frames, no `FINISH`, no TLS exporter binding) over plain TCP. **`lux-join` (`src/peer.cpp` + `lux_join_main.cpp:74-77`)**: **V1 (`0x01`)** over TLS 1.3 AND **maps `network_id == 3` (devnet) to `Profile::Permissive`**, which desyncs against Go `genesis v1.16.27` StrictPQ devnet. | **Breaking version skew**: Go `origin/main` enforces V2 (`0x02`) + TLS channel binding + `FINISH`; both Rust and C++ still speak V1 (`0x01`). |
| **3. P2P Frame Header** | `luxfi/proto node/zap/p2p`: `[4B BE len][1B tag][body]` where **`len = 1 + len(body)`** (length **includes** tag byte), cap `2 MiB`. | **`luxd` (`src/mesh.rs`)**: `lux_consensus::zap` plugin-RPC framing where length **excludes** tag byte. **`lux-join` (`src/wire.rs`)**: exact Go `node/zap/p2p` framing (`len = 1 + body.len()`, cap `2 MiB`). | **`noded` (`mesh_vote_transport.hpp`)**: `lux::zap::wire` plugin-RPC framing where length **excludes** tag byte (cap `128 KiB`). **`lux-join` (`peer_wire.hpp`)**: exact Go `node/zap/p2p` framing (`len = 1 + body.len()`, cap `2 MiB`). | Main daemons must switch from ZAP plugin-RPC framing to `node/zap/p2p` stream framing (`wire.rs` / `peer_wire.hpp`). |
| **4. Session Handshake** | `Tag::Handshake = 4` (networkID, myTime, IP, port, signTime, ECDSA `ipNodeIdSig`, trackedChains, Client, supportedLPs, objectedLPs, knownPeers, BLS `ipBlsSig`, allChains) followed by **`Tag::PeerList = 6`** (flips `finishedHandshake`), `Tag::Ping = 2` / `Tag::Pong = 3`, `Tag::CompressedZstd = 1`. | **`luxd` (`src/mesh.rs`)**: none. **`lux-join` (`src/luxd.rs`)**: full `Handshake(4)`, `PeerList(6)`, `Ping(2)/Pong(3)`, `CompressedZstd(1)`. | **`noded` (`src/mesh.cpp`)**: none. **`lux-join` (`src/peer.cpp`)**: full `Handshake(4)`, `PeerList(6)`, `Ping(2)/Pong(3)`; missing `CompressedZstd(1)` decompression. | Merge `Handshake(4)` + `PeerList(6)` + `Ping(2)/Pong(3)` + `CompressedZstd(1)` into both daemons. |
| **5. Proposals & Queries** | `Tag::PushQuery = 19`, `Tag::PullQuery = 20`, `Tag::Chits = 21`, `Tag::Get = 17`, `Tag::Put = 18`, `Tag::GetAncestors = 15`, `Tag::Ancestors = 16`. | **`luxd` (`src/mesh.rs`)**: custom **`BLOCK = 59`** (raw block bytes, no `PushQuery`/`Chits`). **`lux-join` (`src/luxd.rs`)**: handles `PushQuery(19)` → replies `Chits(21)`. | **`noded` (`mesh_vote_transport.hpp`)**: custom **`kTxMsgType = 0x12 (18)`**, **`kBlockMsgType = 0x13 (19)`**, **`kSyncAskMsgType = 0x14 (20)`**, **`kSyncGiveMsgType = 0x15 (21)`** (collides numerically with `Put/PushQuery/PullQuery/Chits`!). **`lux-join` (`src/peer.cpp`)**: handles `PushQuery(19)` → replies `Chits(21)`. | Retire Rust `BLOCK=59` and C++ `0x12..0x15`; standardize on `node/zap/p2p` tags `15..21`. |
| **6. Quasar Votes & Certs** | **`Tag::Gossip = 24`** (`chainID[32], appBytes`) where `appBytes = "LXQ\x01" \|\| kind(1=VOTE, 2=CERT) \|\| outerBlockID[32] \|\| payload`. Vote payload: `nodeID[20] \|\| u32BE(96) \|\| blsSig[96]` signing 226-byte `"LUX/chain/vote/v2\0"` `CanonicalVoteMessage` (`chains/quorum.go:522-558`). | **`luxd` (`src/mesh.rs`)**: custom **`VOTE = 62`** carrying `u32(226)+msg \|\| u32(20)+node \|\| u32(96)+sig` (incompatible with both Go and C++!). **`lux-join` (`src/luxd.rs::quorum`)**: exact `Tag::Gossip(24)` + `LXQ\x01` envelope! | **`noded` (`mesh_vote_transport.hpp`)**: custom **`kVoteMsgType = 0x11 (17)`** carrying `u32(32)+blockID \|\| u32(48)+blsPK \|\| u32(96)+sig` (188B, incompatible with both Go and Rust!). **`lux-join` (`src/peer.cpp:265-281`)**: exact `Tag::Gossip(24)` + `LXQ\x01` envelope! | Unify both daemons' `VoteTransport` on `Tag::Gossip(24)` + `LXQ\x01` (`kind=1 VOTE`, `kind=2 CERT`). |

## 2. Canonical Connection Sequence (StrictPQ Wire Contract)

Every validator-to-validator link on Lux, Hanzo, and Zoo (mainnet `1`, testnet `2`, devnet `3`, localnet `1337`) executes this exact sequence:

```text
1. TCP connect (dialer = Initiator, acceptor = Responder)
2. mTLS 1.3 handshake (CurvePreferences = [X25519MLKEM768], RequireAnyClientCert)
3. channel = TLS.ExportKeyingMaterial("EXPERIMENTAL lux pq handshake v2", context=nil, len=32)
4. PQHandshake V2 (4-byte BE body length, excludes header, max 16384B):
   a. Initiator -> Responder: INIT  (ver=0x02, profile=0x01, chainID[32], kem=0x01, nodeID[20],
                                     u32+mldsaPub[1952], u32+kemPub[1184], u32+sig[3309])
      sig = ML-DSA-65.Sign(prefix || u32BE(32) || channel, ctx="NODE_PQ_HANDSHAKE_V2/initiator")
   b. Responder -> Initiator: RESP  (ver=0x02, profile=0x01, chainID[32], kem=0x01, nodeID[20],
                                     u32+mldsaPub[1952], u32+kemCT[1088], u32+sig[3309])
      sig = ML-DSA-65.Sign(initBytes || respPrefix || u32BE(32) || channel,
                           ctx="NODE_PQ_HANDSHAKE_V2/responder")
   c. Initiator -> Responder: FINISH (raw 3309-byte ML-DSA-65 sig)
      sig = ML-DSA-65.Sign(bindAEADTranscript(INIT, RESP) || u32BE(32) || channel,
                           ctx="NODE_PQ_HANDSHAKE_V2/finish")
   d. Both sides verify peer NodeID == SHAKE256("NODE_ID_V1" || chainID || 0x42 || peerMLDSAPub)[:20]
      and replace the link's TLS-cert NodeID with the ML-DSA-bound NodeID.
5. P2P Stream (`node/zap/p2p`: [4B BE len = 1 + bodyLen][1B tag][body], max 2 MiB):
   a. Both sides send Tag::Handshake (4) and Tag::PeerList (6) -> session active.
   b. Keepalive via Tag::Ping (2) / Tag::Pong (3); decompress Tag::CompressedZstd (1).
   c. Proposals: Tag::PushQuery (19) -> Tag::Chits (21).
   d. Quasar Votes & Certs: Tag::Gossip (24) carrying chainID[32] + appBytes:
        "LXQ\x01" || kind (0x01=VOTE, 0x02=CERT) || outerBlockID[32] || payload
        where VOTE payload = pqNodeID[20] || u32BE(96) || blsSig[96]
        and blsSig signs 226-byte CanonicalVoteMessage("LUX/chain/vote/v2\0" || ...).
```

## 3. Exact Convergence Diff Checklist for `lux-rs/node` and `lux-cpp/node`

### Rust (`lux-rs/node`)
1. **`src/pq.rs`**:
   - Bump `PROTOCOL_VERSION` from `0x01` → `0x02`.
   - Update `CONTEXT_INITIATOR` → `b"NODE_PQ_HANDSHAKE_V2/initiator"`, `CONTEXT_RESPONDER` → `b"NODE_PQ_HANDSHAKE_V2/responder"`, add `CONTEXT_FINISH = b"NODE_PQ_HANDSHAKE_V2/finish"`.
   - Add `channel: Vec<u8>` to `pq::Config` and append `u32BE(channel.len()) || channel` (`channel_bound`) before signing/verifying `INIT`, `RESP`, and `FINISH`.
   - Add 3rd frame write/read in `initiate` (`write_frame(link, &finish_sig)`) and `respond` (`verify(init.identity_key, &channel_bound(bind_aead_transcript(&init, &resp)), CONTEXT_FINISH, &read_frame(link)?)`).
2. **`src/luxd.rs`**:
   - In `Peer::connect`, after completing TLS 1.3 handshake (`conn.complete_io(&mut sock)`), extract RFC 5705 exporter via `conn.export_keying_material(&mut ch, b"EXPERIMENTAL lux pq handshake v2", None)` and call `pq::greet` over `rustls::Stream::new(&mut conn, &mut sock)` whenever `profile.is_strict()` (networks 1, 2, 3, 1337), adopting `session.peer` as the link `NodeId`.
3. **`src/host.rs` + `src/mesh.rs` + `src/main.rs`**:
   - Replace plain-TCP `Host` + plugin-framed `Mesh` (`BLOCK=59`, `VOTE=62`) with bidirectional mTLS 1.3 + `pq::greet` V2 + `wire.rs` (`node/zap/p2p`) framing (`Handshake(4)`, `PeerList(6)`, `PushQuery(19)`, `Chits(21)`, `Gossip(24)` + `luxd::quorum` `LXQ\x01`).

### C++ (`lux-cpp/node`)
1. **`include/lux/node/pq_handshake.hpp` + `src/pq_handshake.cpp`**:
   - Bump `kProtocolVersionV1 = 0x01` → `kProtocolVersionV2 = 0x02`.
   - Update `kContextInitiator` → `"NODE_PQ_HANDSHAKE_V2/initiator"`, `kContextResponder` → `"NODE_PQ_HANDSHAKE_V2/responder"`, add `kContextFinish = "NODE_PQ_HANDSHAKE_V2/finish"`.
   - Pass `std::span<const std::uint8_t> channel` (from OpenSSL `SSL_export_keying_material(ssl, buf, 32, "EXPERIMENTAL lux pq handshake v2", 32, nullptr, 0, 0)`) into `run_initiator`/`run_responder`, appending `u32BE(channel.size()) || channel` to every signed buffer, and exchange the 3rd `FINISH` frame.
2. **`src/lux_join_main.cpp`**:
   - Fix `profile_of(uint32_t network_id)` (line 74-77): return `Profile::StrictPQ` for `network_id == 3` (devnet) as well as 1, 2, 1337, matching Go `genesis v1.16.27` (`8dcc494`).
3. **`src/peer.cpp`**:
   - Add `Tag::CompressedZstd (1)` decompression branch in `Peer::read_frame_dispatch` (using `ZSTD_decompress` bounded by `peer_wire::kMessageMax`).
4. **`src/mesh.cpp` + `include/lux/node/mesh_vote_transport.hpp` + `src/run.cpp`**:
   - Wrap accepted and dialed peer sockets in `peer_tls::Connection` (mTLS 1.3 `X25519MLKEM768`) before `pq::run_initiator`/`pq::run_responder` V2, then drive `peer_wire` (`Handshake(4)`, `PeerList(6)`, `PushQuery(19)`, `Chits(21)`, `Gossip(24)` + `LXQ\x01`) instead of `lux::zap::wire` (`kVoteMsgType=0x11`, `kBlockMsgType=0x13`).

## 4. Executable Verification Harness

`wire_bridge.go` and `wire_bridge_test.go` in this package execute:
- Real mTLS 1.3 (`X25519MLKEM768`) + real Go `mesh/peer.RunPQHandshakeConn` V2 (`INIT → RESP → FINISH` + RFC 5705 `TLSChannel` binding + anti-downgrade refusal).
- Byte-for-byte golden parity against `lux-rs/node/src/luxd.rs` (`GO` / `GO_DEGRADE` 226-byte `LUX/chain/vote/v2\0` canonical vote vectors) and `lux-cpp/node/src/peer.cpp` (`LXQ\x01` + `node/zap/p2p` frames).
- Live 4-validator heterogeneous quorum simulations over loopback mTLS 1.3 sockets for all three topologies (`2G+1R+1C`, `1G+2R+1C`, `1G+1R+2C`), snapshot crossover certificate continuity, and `HIP-1482` Plane A failover isolation.
