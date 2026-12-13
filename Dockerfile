# The version is supplied as a build argument rather than hard-coded
# to minimize the cost of version changes. Must be >= the `go` directive
# in go.mod (1.26.8); luxfi/evm pulls luxfi/upgrade@v1.0.1 which
# floors the toolchain at 1.26.8. Pinned to the latest stable patch so the
# image ships current compiler/stdlib security fixes; the builder stage also
# sets GOTOOLCHAIN=auto so a future floor bump downloads rather than fails.
ARG GO_VERSION=1.26.8

# ============= Go Installation Stage ================
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS go-installer

RUN apt-get update && apt-get install -y --no-install-recommends \
    wget ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ARG GO_VERSION
ARG BUILDPLATFORM

# Download Go for build platform
RUN BUILDARCH=$(echo ${BUILDPLATFORM} | cut -d / -f2) && \
    wget -q "https://go.dev/dl/go${GO_VERSION}.linux-${BUILDARCH}.tar.gz" && \
    tar -C /usr/local -xzf "go${GO_VERSION}.linux-${BUILDARCH}.tar.gz" && \
    rm "go${GO_VERSION}.linux-${BUILDARCH}.tar.gz"

# ============= Compilation Stage ================
# Always use the native platform to ensure fast builds
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS builder

# Copy Go from installer stage
COPY --from=go-installer /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:${PATH}"

# A go.mod `go` directive newer than the toolchain above is a hard failure
# under GOTOOLCHAIN=local. `auto` lets go fetch the required toolchain
# (checksum-verified via sum.golang.org) instead of dying at the floor.
ENV GOTOOLCHAIN=auto

# Install build dependencies (ca-certificates needed for go mod download)
# libc6-dev-arm64-cross needed for cross-compiling to ARM64
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libc6-dev make git ca-certificates wget \
    gcc-aarch64-linux-gnu gcc-x86-64-linux-gnu \
    libc6-dev-arm64-cross libc6-dev-amd64-cross \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Skip checksum verification for luxfi + hanzoai packages: both are cross-org
# deps not registered in the public sum.golang.org / proxy (reading e.g.
# hanzoai/vfs@v0.4.1's go.mod via the public sumdb 404s and fails the build).
# GOPRIVATE is the one that governs checksum verification; GONOSUMCHECK predates
# modules and Go ignores it. Our own modules must be listed here: a tag that was
# ever moved no longer matches what the public checksum database recorded for it,
# and every later build that resolves that version dies on
#   verifying go.mod: checksum mismatch / SECURITY ERROR
# even though nothing in the build is wrong. The remaining plugin stages resolve transitive
# luxfi versions we do not choose, so the exclusion has to cover the whole org.
ENV GOPRIVATE=github.com/luxfi/*,github.com/lux-private/*,github.com/hanzoai/*
# GONOPROXY is narrower than GOPRIVATE on purpose: keep fetching through the proxy
# (gonum.org is flaky direct), and go direct only for the modules the proxy cannot
# see. Setting GOPRIVATE alone would silently take everything off the proxy.
ENV GOPROXY=https://proxy.golang.org,direct
ENV GONOPROXY=github.com/lux-private/*,github.com/hanzoai/*
ENV GOFLAGS="-mod=mod"

# Copy and download lux dependencies using go mod.
# Some luxfi/* modules (e.g. corona) are private and require a token to
# resolve via go mod. The token is injected as a BuildKit secret from the
# CI workflow; locally, set DOCKER_BUILDKIT=1 and pass
# `--secret id=ghtok,src=$HOME/.gh-token`. If the secret is absent the
# build still attempts the download (works when all deps are public).
COPY go.mod .
COPY go.sum .
# Every module this builds from is PUBLIC — go.mod names nothing under
# lux-private/ or luxcpp/ — so the module download authenticates to nothing and
# fetches anonymously. The credential below is scoped to the two private orgs
# only, so that a private module added later resolves without this step having
# to be rediscovered, while github.com at large stays anonymous.
#
# Scoping is the point, not tidiness. Three release builds failed here:
#
#   * Twice because the token was interpolated into a URL's authority —
#     `url."https://x-access-token:$(cat …)@github.com/".insteadOf` — where a
#     single `/` in the token ends the authority early and git resolves the
#     credential prefix as a hostname:
#         Could not resolve host: x-access-token
#     which reads as DNS rather than as quoting.
#
#   * Once because the fix for that sent the token as an Authorization header
#     for ALL of github.com. The token is a registry credential: it logs in to
#     ghcr.io, and it cannot read repositories. Presenting it made GitHub answer
#     401 for github.com/hanzoai/vfs — a PUBLIC repository that had been served
#     anonymously all along:
#         fatal: could not read Username for 'https://github.com'
#     A wrong credential is worse than none, because none is a 200.
#
# base64 is used rather than URL interpolation because a header value has no
# character that can truncate it, so this stays correct when the token is next
# rotated to a different shape.
RUN --mount=type=secret,id=ghtok,required=false \
    if [ -s /run/secrets/ghtok ]; then \
        auth="Authorization: Basic $(printf 'x-access-token:%s' "$(cat /run/secrets/ghtok)" | base64 | tr -d '\n')"; \
        git config --global http."https://github.com/lux-private/".extraheader "$auth"; \
        git config --global http."https://github.com/luxcpp/".extraheader "$auth"; \
        # luxfi holds private modules beside the public ones every build needs, so
        # a header scoped to luxfi/ must be one GitHub accepts: a token that cannot
        # read repositories turns each public luxfi fetch into a 401. Present it
        # there only when it has just fetched a public luxfi repository with it.
        # The same holds for the other orgs go.mod pulls private modules from.
        if git -c http."https://github.com/".extraheader="$auth" ls-remote https://github.com/luxfi/node HEAD >/dev/null 2>&1; then \
            git config --global http."https://github.com/luxfi/".extraheader "$auth"; \
            git config --global http."https://github.com/zap-proto/".extraheader "$auth"; \
            git config --global http."https://github.com/hanzoai/".extraheader "$auth"; \
        else \
            echo "WARN: ghtok is not accepted for github.com/luxfi; private luxfi modules will not resolve"; \
        fi; \
    fi && \
    sed -i -E '/^github.com\/(luxfi|hanzoai)\//d' go.sum && \
    go mod download -x

# Copy the code into the container
COPY . .

# Ensure pre-existing builds are not available for inclusion in the final image
RUN [ -d ./build ] && rm -rf ./build/* || true

ARG TARGETPLATFORM
ARG BUILDPLATFORM

# Per SCALE_STANDARD.md §2 (https://github.com/hanzoai/hips/blob/main/docs/SCALE_STANDARD.md)
# — every Go production Dockerfile that emits JSON to a client builds
# with GOEXPERIMENT=jsonv2. Verified -12% time / -23% allocs on the
# edge POST roundtrip vs encoding/json v1. Applies to luxd + every
# in-stage VM plugin build below.
#
# Pinned here for luxd and for every build stage below, so one experiment
# setting governs the whole image.
ARG GO_EXPERIMENT=jsonv2
ENV GOEXPERIMENT=${GO_EXPERIMENT}

# Configure a cross-compiler if the target platform differs from the build platform.
#
# build_env.sh is used to capture the environmental changes required by the build step since RUN
# environment state is not otherwise persistent.
RUN if [ "$TARGETPLATFORM" = "linux/arm64" ] && [ "$BUILDPLATFORM" != "linux/arm64" ]; then \
    echo "export CC=aarch64-linux-gnu-gcc" > ./build_env.sh \
    ; elif [ "$TARGETPLATFORM" = "linux/amd64" ] && [ "$BUILDPLATFORM" != "linux/amd64" ]; then \
    echo "export CC=x86_64-linux-gnu-gcc" > ./build_env.sh \
    ; else \
    echo "export CC=gcc" > ./build_env.sh \
    ; fi

# Fetch pre-built lux-accel (GPU crypto library). The release assets live in
# the PRIVATE luxcpp/accel repo (resolves to lux-private/accel) — an
# unauthenticated GitHub release-download 404s, so the fetch is authenticated
# with the same `ghtok` BuildKit secret used for private go modules. It is
# also best-effort (matches the cevm/lpm fetch contract below): the library is
# ONLY linked at CGO_ENABLED=1, so a CGO_ENABLED=0 build (the canonical CI/devnet
# build, pure-Go) does not need it and must not fail when it is unreachable.
ARG ACCEL_VERSION=v0.1.0
RUN --mount=type=secret,id=ghtok,required=false \
    ARCH=$(echo ${TARGETPLATFORM} | cut -d / -f2) && \
    if [ "$ARCH" = "amd64" ]; then ACCEL_ARCH="linux-x86_64"; else ACCEL_ARCH="linux-arm64"; fi && \
    mkdir -p /usr/local/include /usr/local/lib && \
    AUTH=""; [ -s /run/secrets/ghtok ] && AUTH="--header=Authorization: Bearer $(cat /run/secrets/ghtok)"; \
    ( wget -q ${AUTH:+"$AUTH"} \
        "https://github.com/luxcpp/accel/releases/download/${ACCEL_VERSION}/lux-accel-${ACCEL_ARCH}.tar.gz" \
        -O /tmp/accel.tar.gz \
      && tar -xzf /tmp/accel.tar.gz -C /usr/local \
      && rm /tmp/accel.tar.gz \
      && ldconfig 2>/dev/null \
    ) || echo "WARN: lux-accel ${ACCEL_VERSION} fetch skipped (private/unreachable; GPU accel unused at CGO_ENABLED=0)"

# Fetch pre-built luxcpp/cevm libs (libevm, libevm-gpu, libluxgpu,
# libcevm_precompiles + go_bridge.h). When CGO_ENABLED=1 these libraries are
# linked into the C-Chain plugin via github.com/luxfi/chains/evm/cevm
# and become the default execution backend (parallel + GPU EVM).
#
# The release assets live in the PRIVATE lux-private/cevm repo, so the fetch is
# authenticated with the same `ghtok` secret as the private go modules and
# lux-accel above. Best-effort, like lux-accel: only a build that asks for the
# cevm backend (CGO_ENABLED=1 plus the cevm build tag) actually needs these.
ARG CGO_ENABLED=1
ARG CEVM_VERSION=v0.51.10
ARG CEVM_REPO=lux-private/cevm
RUN --mount=type=secret,id=ghtok,required=false \
    if [ "${CGO_ENABLED}" = "1" ]; then \
        ARCH=$(echo ${TARGETPLATFORM} | cut -d / -f2) && \
        if [ "$ARCH" = "amd64" ]; then CEVM_ARCH="linux-x86_64"; else CEVM_ARCH="linux-arm64"; fi && \
        AUTH=""; [ -s /run/secrets/ghtok ] && AUTH="--header=Authorization: Bearer $(cat /run/secrets/ghtok)"; \
        ( wget -q ${AUTH:+"$AUTH"} \
            "https://github.com/${CEVM_REPO}/releases/download/${CEVM_VERSION}/luxcpp-cevm-${CEVM_ARCH}.tar.gz" \
            -O /tmp/cevm.tar.gz \
          && tar -xzf /tmp/cevm.tar.gz -C /usr/local \
          && rm /tmp/cevm.tar.gz \
          && ldconfig 2>/dev/null \
        ) || echo "WARN: cevm ${CEVM_VERSION} fetch skipped (unreachable; needed only with the cevm build tag)" ; \
    else \
        echo "CGO_ENABLED=0: skipping cevm fetch (pure-Go fallback build)" ; \
    fi

# Build node. CGO_ENABLED=1 (default) links luxcpp/cevm for parallel + GPU EVM.
# Set CGO_ENABLED=0 for portable pure-Go builds without the native libs.
ARG RACE_FLAG=""
ARG LUXD_COMMIT=""
ENV CGO_ENABLED=${CGO_ENABLED}
RUN . ./build_env.sh && \
    # `COPY . .` above restored the committed go.sum (stale first-party hashes when
    # a luxfi/hanzoai module was re-tagged). Re-strip first-party lines so -mod=mod
    # re-records the CURRENT content hashes already in the module cache (from the
    # `go mod download` step). Without this, a re-tag => go.sum SECURITY ERROR.
    sed -i -E '/^github.com\/(luxfi|hanzoai)\//d' go.sum && \
    echo "{CC=$CC, TARGETPLATFORM=$TARGETPLATFORM, BUILDPLATFORM=$BUILDPLATFORM, CGO_ENABLED=${CGO_ENABLED}}" && \
    export GOARCH=$(echo ${TARGETPLATFORM} | cut -d / -f2) && \
    export LUXD_COMMIT="${LUXD_COMMIT}" && \
    # The daemon is built here, not through a script: this stage called one
    # that is not in the repository, so the image could not be built at all
    # and every attempt failed naming a file nobody had written. One command,
    # the same one the Makefile runs, landing where the runtime stage copies
    # from — and it runs the binary once, because a build that produced
    # something that will not start is a build that failed later.
    mkdir -p /build/build && \
    GOFLAGS="-mod=mod" GOWORK=off go build ${RACE_FLAG} -trimpath \
        -ldflags "-X github.com/luxfi/node/version.GitCommit=${LUXD_COMMIT}" \
        -o /build/build/luxd ./cmd/luxd && \
    /build/build/luxd --version

# ============= EVM plugin + C-Chain repair tool ================
# The C-Chain itself runs in-process: node/vms.go registers evm.Factory, and
# vms/registry Reload skips a plugin file whose VM ID already has a factory, so
# THIS file is never loaded as the C-Chain. It is baked because app chains use
# an EVM VM that is not registered in-process (VM ID ag3GReYP..., hanzo, zoo,
# pars, spc, osage): the deploy's startup copies this file to that ID in the
# plugin directory. It is built from the luxfi/evm pin luxd links, so plugin and
# node share one vm/api line.
#
# repair-cchain, the fail-closed offline tool that reconciles a legacy
# pre-certification accepted tip, builds from the same pin. It is inert during
# normal startup; run it from an init container while luxd is stopped.
#
# Seam pin assertion: atomiczap.Apply refuses a database batch across the
# process boundary (ErrBatchUnsupported), so the evm source this image links
# must carry the batch-less Accept. A pin below the fix makes the first block
# that stages an atomic op fatal, and Accept failure is fail-closed in the
# engine. Its D-Chain twin sits at the dex build.
RUN --mount=type=cache,target=/root/.cache/go-build \
    . /build/build_env.sh && \
    mkdir -p /luxd/build/plugins && \
    export GOARCH=$(echo ${TARGETPLATFORM} | cut -d / -f2) CGO_ENABLED=0 GOFLAGS=-mod=mod GOWORK=off && \
    go build -trimpath -ldflags="-s -w" -o /luxd/build/plugins/mgj786NP7uDwBCcq6YwThhaN8FLyybkCa4zBWTQbNgmK6k9A6 github.com/luxfi/evm/plugin && \
    go build -trimpath -ldflags="-s -w" -o /luxd/build/repair-cchain github.com/luxfi/evm/cmd/repair-cchain && \
    chmod +x /luxd/build/plugins/mgj786NP7uDwBCcq6YwThhaN8FLyybkCa4zBWTQbNgmK6k9A6 /luxd/build/repair-cchain && \
    EVM_DIR="$(go list -m -f '{{.Dir}}' github.com/luxfi/evm)" && \
    grep -qE 'atomicSM\.Apply\(atomicReqs\)' "${EVM_DIR}/plugin/evm/block.go" \
        || { echo "FATAL: linked luxfi/evm has no batch-less 'atomicSM.Apply(atomicReqs)' in plugin/evm/block.go. A pin below the fix halts the chain on the first atomic op."; exit 1; } && \
    ! grep -nE '\.Apply\([^)]+,' "${EVM_DIR}/plugin/evm/block.go" \
        || { echo "FATAL: linked luxfi/evm passes a second argument to Apply; atomiczap refuses a batch across the process boundary (ErrBatchUnsupported)."; exit 1; }

# ============= Native D-Chain DEX VM Plugin Stage ================
# The D-Chain (dexvm slot, vmID mDVT5EWMumBp3LCqvKwuyZQeY1VXr1jvjGNAt8nL4UFiXvqXr)
# is the NATIVE consensus matcher VM: github.com/luxfi/dex/pkg/dchain implements
# block.ChainVM and runs the lx.OrderBook matcher INSIDE luxd consensus
# (Block.Verify against a versiondb overlay; Block.Accept commits) — the trade IS
# the D-Chain state transition, sequenced by luxd's multi-validator engine. This
# REPLACES the chains/dexvm proxy (which relayed clob_* over ZAP to a standalone
# dchain-venue): there is no DexZapEndpoint and no standalone venue in the trading
# path. That proxy is deleted — it kept building for this slot after losing it, and
# its clob_* wire had stopped matching the venue's dex_* names, so installing it
# produced a node that loaded, passed health, and answered nothing.
#
# cmd/dexd (renamed from cmd/dchain in the v1.14 line — it is the ONE D-Chain
# binary, plugin mode by default) wraps the VM in the SAME rpc.Serve plugin
# harness luxfi/evm boots through, and is pure-Go (CGO=0) — the optional GPU AMM
# accelerator in pkg/lx is a separate concern gated by its own cuda/metal tags and
# is NOT linked here. v1.5.10 is the first tag whose cmd/dchain builds CGO=0
# (drops the phantom dchain+cgo gate); v1.5.11 wires CLOB order ingestion over the
# node HTTP router (VM.CreateHandlers -> /v1/chain/D/dex/<method>, pkg/dchain/ingest.go)
# so an order POSTed to the node flows submitTx -> mempool -> consensus -> Verify
# (match) -> Accept; v1.5.12 persists the head block so the VM survives a restart
# once advanced past genesis (GetBlock(lastAccepted) no longer ErrNotFound);
# v1.5.13 indexes processing blocks so the plugin transport's ID-only Accept
# (GetBlock(builtID)) resolves the just-built block — without it the engine's
# self-finalize Accept is a silent no-op and the clob submitTx waiter hangs (no
# D-Chain blocks). v1.5.14 consumes luxfi/database v1.20.4, which fixes prefixdb
# returning ZERO rows for a nil-start prefix scan over a prefixdb-wrapped chain
# DB (every plugin VM via vm/rpc) — that stranded the native D-Chain order book
# (rebuildBookFromDB folded empty -> 0 fills despite committed asks). v1.5.15 adds
# the committed-state READ surface (clob_get_trades/orders/markets/book over
# /v1/chain/D/dex/<method>, pkg/dchain/read.go): read-only JSON of the durable trade
# log / resting book / markets, served beside the writes with ZERO consensus
# impact. Needed to VERIFY a fill replicated identically across validators (query
# every node, diff the trade rows + head root) and to feed markets-display (native
# fills are trade: rows). Bump with every dex release that changes the VM, with go.mod's pin.
#
# v1.5.15 -> v1.14.4 IS A LINEAGE CHANGE, NOT A PATCH. v1.5.15 is not an ancestor
# of main (278 commits diverged) and its pkg/dchain has NO atomic.go and NO
# drive.go: that D-Chain cannot import a C->D intent or export a D->C fill at
# all. Every fleet running it has a structurally absent settlement seam, so
# fixing the ZAP atomic transport and the intent discovery trait changes nothing
# while this pin stands. The v1.14 line is where the seam lives, and v1.14.4
# pins luxfi/vm v1.3.6 so the plugin actually receives shared memory.
#
# Treat this as a D-Chain VM upgrade and roll it like one: it changes block
# production (the autonomous seam drive emits import/export txs inside
# BuildBlock), so a mixed fleet across this line does NOT agree on block
# contents. One validator at a time, D-Chain only, and never below quorum.
#
# v1.14.4 -> v1.14.6 IS A WIRE FLAG DAY, and two separate things ride on it.
#
# (1) THE SEAM ONLY NOW PLACES AN ORDER. Through v1.14.5 the C->D object carried
# VALUE only, so the D-Chain consumed an intent, credited the taker, and stopped.
# Nothing crossed, nothing was exported, and 0x9999 emitted zero events on every
# chain since genesis. v1.14.6 carries the taker's operation (market, side,
# limit, size) in the object and builds their order from it. It REQUIRES
# precompile >= v0.19.7 on the C side (hence luxfi/evm v1.104.26): the two
# repos pin the same 118-byte golden vector and the same .v2 discovery trait.
#
# (2) THE TxImport BODY WIDENED, 32 -> 150 bytes, because the object's own bytes
# now ride in the transaction (execution that reads shared memory cannot be
# replayed: the consuming Remove lands at Accept, so the next node to sync finds
# the object gone and dies on `execution root mismatch`). An OLD node's
# bodySize(TxImport) is 32, so a new seam block fails ParseBlock outright — it is
# rejected as UNPARSEABLE, never executed differently. A mixed fleet across this
# line STALLS on seam blocks; it cannot fork. No historical block on any network
# contains a TxImport, so there is no retroactive effect and no re-sync risk
# below the line.
#
# Roll every D validator to this image BEFORE the first v2 intent is minted on C.
# Until then the drive finds nothing (it enumerates the .v2 trait, which no
# pre-v0.19.7 C node writes) and emits no seam tx at all.
#
# THE DRIVE IS STATUS-DRIVEN as of v1.14.10, and that is a correctness fix, not a
# refactor: through v1.14.9 the drive emitted the import and the taker's order as a PAIR
# in one block, so a proposer that included the import and omitted the order produced a
# valid block whose escrow was stuck open forever — the taker's value stranded in a
# keyless D account while C's deadline reclaim refunded them. Any proposer could do it to
# any swap, for free. Do not pin a DEX_REF below v1.14.10 with the seam enabled.
#
# THE DEPLOYED FLEET IS NOT ON THE PIN ABOVE IT. Probing devnet's running plugin
# (grep the vendored module strings out of /data/plugins/mDVT5...) shows luxfi/dex
# v1.5.15, not v1.14.x — the image predates this ARG. That matters twice:
#
#   - v1.5.15 HAS the HTTP surface, under the OLD method names: /v1/chain/D/dex/clob_*
#     answers 200 today (clob_get_markets returns height 0, markets []). A probe of
#     /v1/chain/D/dex/dex_* returning 404 means "old names", NOT "no surface". The
#     rename landed in dex 28970d8 (clob_* -> dex_*).
#   - v1.5.15 has NO atomic.go and NO drive.go, so that D-Chain cannot import a C->D
#     intent or export a D->C fill AT ALL. Every fleet on it has a structurally
#     absent seam, which is the real reason nothing has ever traded — not the wire,
#     not the trait, not funding.
#
# So this bump is a D-Chain LINEAGE change on the running fleet (v1.5.15 -> v1.14.x),
# not a patch. Devnet's D-Chain is at height 0 with 0 markets on all 5 validators, so
# there is no accumulated state for it to disagree with.
# v1.14.31, not v1.14.25. Two things landed in between that a fleet must not run
# without:
#
#   1. executeImport guarded only the C chain id while executeExport also guarded
#      shared memory. The halves disagreed, and Block.verifyImports returned nil
#      when shared memory was nil on the reasoning that "executeImport rejects
#      without a C chain id" — it rejects without a chain ID, not without shared
#      memory. Both ends guard both conditions now.
#
#   2. A duplicate delivery of an already-consumed claim read as unbacked, so the
#      block was rejected, Reject requeued every tx, and the next build failed
#      identically — a permanent halt, measured at four rounds stuck on one
#      height. Delivery is permissionless by design, so duplicates are the steady
#      state rather than an attack. verifyImports rejects the block for safety;
#      BuildBlock holds the delivery and retries for liveness.
#
# The genesis construction is byte-identical across that range — pkg/dchain
# genesis.go and state.go do not differ between v1.14.25 and v1.14.31, and all
# twelve genesis vectors including TestGenesisLiveFleets pass at v1.14.31. So the
# founding values published for the re-foundation are unchanged by this bump.
# The dex version is the one luxd's go.mod pins (the same rule the chains stage
# used), so the D-Chain plugin and the node cannot name different dex releases.
RUN --mount=type=cache,target=/root/.cache/go-build \
    DEX_REF="$(awk '$1=="github.com/luxfi/dex"{print $2; exit}' /build/go.mod)" && \
    if [ -z "${DEX_REF}" ]; then echo "go.mod names no luxfi/dex version" >&2; exit 1; fi && \
    echo "building dexd from go.mod pin ${DEX_REF}" && \
    mkdir -p /luxd/build/plugins && \
    git clone --depth 1 --branch ${DEX_REF} https://github.com/luxfi/dex.git /tmp/dex && \
    find /tmp/dex -name go.sum -exec sed -i -E '/^github.com\/(luxfi|hanzoai)\//d' {} + && \
    cd /tmp/dex && \
    # dex v1.14.4 pins luxfi/api v1.1.3 and luxfi/vm v1.3.6 itself, so the ZAP
    # wire aligns with the node without an override here. The former forced
    # api@v1.0.16 is GONE: forcing an api version below what luxfi/vm requires
    # would strip the cross-chain atomic messages back out of the dexvm plugin
    # and re-dark the seam this bump exists to open.
    . /build/build_env.sh && \
    GOARCH=$(echo ${TARGETPLATFORM} | cut -d / -f2) \
    CGO_ENABLED=0 GOFLAGS=-mod=mod \
    go build -ldflags="-s -w" \
        -o /luxd/build/plugins/mDVT5EWMumBp3LCqvKwuyZQeY1VXr1jvjGNAt8nL4UFiXvqXr ./cmd/dexd && \
    chmod +x /luxd/build/plugins/mDVT5EWMumBp3LCqvKwuyZQeY1VXr1jvjGNAt8nL4UFiXvqXr && \
    test -s /luxd/build/plugins/mDVT5EWMumBp3LCqvKwuyZQeY1VXr1jvjGNAt8nL4UFiXvqXr \
        || { echo "FATAL: native D-Chain (dexvm) plugin missing — D-Chain cannot start"; exit 1; } && \
    # SEAM PIN ASSERTION — the D-Chain half. Twin of the C-Chain check at the evm build;
    # the same ErrBatchUnsupported refusal halts D on its first seam settle.
    grep -qE 'sm\.Apply\(ar\.reqs\)' pkg/dchain/atomic.go \
        || { echo "FATAL: dex ${DEX_REF} pkg/dchain/atomic.go has no batch-less 'sm.Apply(ar.reqs)'. A pin below v1.14.5 halts D-Chain on the first seam settle."; exit 1; } && \
    ! grep -nE '\.Apply\([^)]+,' pkg/dchain/atomic.go \
        || { echo "FATAL: dex ${DEX_REF} passes a second argument to Apply — atomiczap refuses a batch across the process boundary (ErrBatchUnsupported)."; exit 1; } && \
    # The D-side reproducibility defect: executeImport must take the object as a
    # PARAMETER (it travels in the tx body), never read it from shared memory during
    # execute(). execute() is compared against the block's execRoot, and sm.Get reads
    # live cross-chain memory outside that root — a node re-executing an accepted block
    # finds the object already consumed, derives a different root, and can never sync
    # past the first swap the seam settles. Fixed in v1.14.10; pinned here so it stays fixed.
    grep -qE 'func \(vm \*VM\) executeImport\(.*object \[\]byte' pkg/dchain/atomic.go \
        || { echo "FATAL: dex ${DEX_REF} executeImport does not carry the object as a parameter — a re-executing node will fail 'execution root mismatch' and can never bootstrap past a settle."; exit 1; } && \
    # WIRE NAMESPACE ASSERTION. A VM is reachable only through the method names it
    # answers, and a plugin that answers names nobody dials still loads and still
    # passes health — every order is a silent no-op on a chain that reports up. The
    # venue registers dex_*; clob_* was the wire of a proxy (formerly chains/dexvm)
    # that spoke to nothing and has been deleted. Checked here because this is where
    # the source exists; no runtime probe distinguishes the two.
    grep -rq '"dex_place"' pkg/ \
        || { echo "FATAL: dex ${DEX_REF} does not register the dex_* wire namespace — a D-Chain plugin built from it would load into the slot and answer nothing."; exit 1; } && \
    ! grep -rq '"clob_' pkg/ \
        || { echo "FATAL: dex ${DEX_REF} carries the dead clob_* wire namespace. Nothing answers those names on either side."; exit 1; } && \
    # GENESIS ASSERTION. The D-Chain's height-0 block must come from the document
    # recorded in its P-Chain CreateChainTx, never from this binary. A pin that
    # derives genesis from compiled-in defaults gives every wiped node a chain of
    # its own, silently and while reporting healthy — and wiping chainData is the
    # ordinary repair, so the ordinary repair is what strands the validator. Both
    # halves are required: read the delivered document, and refuse to found from
    # one that never arrived. Asserted here because this line selects the source
    # and no runtime probe distinguishes a right genesis from a lucky one.
    grep -q 'refusing to found a chain with no creation document' pkg/dchain/genesis.go \
        || { echo "FATAL: dex ${DEX_REF} founds a chain from an empty creation document — a wiped node would adopt this binary's genesis and partition alone. Pin v1.14.25 or later."; exit 1; } && \
    rm -rf /tmp/dex

# lpm (Lux Plugin Manager) -- optional, skip if build fails
RUN --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=cache,target=/root/go/pkg/mod \
    GOARCH=$(echo ${TARGETPLATFORM} | cut -d / -f2) && \
    git clone --depth 1 https://github.com/luxfi/lpm.git /tmp/lpm && \
    cd /tmp/lpm && \
    CGO_ENABLED=0 go build -ldflags="-s -w" -o /luxd/build/lpm ./main && \
    rm -rf /tmp/lpm || echo "WARN: lpm build skipped (non-critical)"

# Image gate. The release image is these files copied out of this stage, so what
# the image carries is decided here, and a failure stops the build before a tag
# can publish it. It covers the two plugins that actually load: the EVM plugin
# (app chains) and dexd (D-Chain). The other chain VMs are linked into luxd and
# are covered by luxd's own build.
#   1. both plugin files exist and are non-empty;
#   2. each carries Go build info (a binary without it fails the gate);
#   3. the EVM plugin was built against the same luxfi/vm as luxd, so it speaks
#      luxd's api/vm line.
# dexd's luxfi/vm is printed, not compared: luxfi/dex carries its own vm line
# and the node talks to it over the versioned plugin protocol. Not covered: the
# final image's layout (the COPY lines put these files there) and executing
# the plugins, which needs the target architecture.
RUN DEX_REF="$(awk '$1=="github.com/luxfi/dex"{print $2; exit}' /build/go.mod)" && \
    vm_of() { go version -m "$1" 2>/dev/null | awk '$1=="dep" && $2=="github.com/luxfi/vm"{print $3; exit}'; } && \
    node_vm="$(vm_of /build/build/luxd)" && \
    [ -n "$node_vm" ] || { echo "FATAL: luxd carries no luxfi/vm build info"; exit 1; } && \
    evm=/luxd/build/plugins/mgj786NP7uDwBCcq6YwThhaN8FLyybkCa4zBWTQbNgmK6k9A6 && \
    dex=/luxd/build/plugins/mDVT5EWMumBp3LCqvKwuyZQeY1VXr1jvjGNAt8nL4UFiXvqXr && \
    for p in "$evm" "$dex"; do \
        test -s "$p" || { echo "FATAL: plugin $p missing or empty"; exit 1; }; \
        [ -n "$(vm_of "$p")" ] || { echo "FATAL: plugin $p carries no luxfi/vm build info"; exit 1; }; \
    done && \
    [ "$(vm_of "$evm")" = "$node_vm" ] \
        || { echo "FATAL: EVM plugin has luxfi/vm $(vm_of "$evm"), luxd has $node_vm"; exit 1; } && \
    echo "luxd and the EVM plugin: luxfi/vm ${node_vm}; dexd ${DEX_REF}: luxfi/vm $(vm_of "$dex")"

# Create this directory in the builder to avoid requiring anything to be executed in the
# potentially emulated execution container.
RUN mkdir -p /luxd/build

# ============= Runtime Stage ================
# Commands executed in this stage may be emulated (i.e. very slow) if TARGETPLATFORM and
# BUILDPLATFORM have different arches.
FROM debian:12-slim AS execution

# Install runtime dependencies (curl for RPC, git for lpm source installs, ca-certificates for TLS)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

# GPU crypto library (optional -- only present when built with CGO_ENABLED=1 + luxcpp).
# Pure Go fallbacks are used when the library is absent.
RUN ldconfig 2>/dev/null || true

# The two plugins that load: the EVM plugin (app chains) and dexd (D-Chain).
COPY --from=builder \
    /luxd/build/plugins/mgj786NP7uDwBCcq6YwThhaN8FLyybkCa4zBWTQbNgmK6k9A6 \
    /luxd/build/plugins/mDVT5EWMumBp3LCqvKwuyZQeY1VXr1jvjGNAt8nL4UFiXvqXr \
    /luxd/build/plugins/
WORKDIR /luxd/build

# Copy the executables into the container
COPY --from=builder /build/build/ .
COPY --from=builder /luxd/build/repair-cchain ./repair-cchain

# Create plugins directory and lpm state directory
RUN mkdir -p /luxd/build/plugins /root/.lpm /root/.lux/plugins

# Add lpm to PATH
ENV PATH="/luxd/build:${PATH}"

EXPOSE 9630 9631

CMD [ "./luxd" ]
