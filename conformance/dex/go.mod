// The AMM/DEX differential. Its own module for the same reason
// conformance/gen is: it links an EVM ABI and signer, which the node host
// must not carry.
module lux.network/node/conformance/dex

go 1.27.1

require (
	lux.network/crypto v1.20.14
	lux.network/geth v1.20.4
	golang.org/x/crypto v0.52.0
)

require (
	github.com/bits-and-blooms/bitset v1.24.4 // indirect
	github.com/cenkalti/backoff v2.2.1+incompatible // indirect
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/consensys/gnark-crypto v0.20.1 // indirect
	github.com/crate-crypto/go-eth-kzg v1.5.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/ethereum/c-kzg-4844/v2 v2.1.7 // indirect
	github.com/gorilla/rpc v1.2.1 // indirect
	github.com/grandcat/zeroconf v1.0.0 // indirect
	github.com/holiman/uint256 v1.3.2 // indirect
	lux.network/accel v1.3.4 // indirect
	lux.network/cache v1.3.6 // indirect
	lux.network/container v0.2.6 // indirect
	lux.network/crypto/ipa v1.2.5 // indirect
	lux.network/ids v1.3.5 // indirect
	lux.network/log v1.6.4 // indirect
	lux.network/math v1.5.4 // indirect
	lux.network/math/big v0.1.1 // indirect
	lux.network/mdns v0.2.2 // indirect
	lux.network/metric v1.11.4 // indirect
	lux.network/mock v0.2.1 // indirect
	lux.network/pq v1.1.3 // indirect
	lux.network/zap v1.2.12 // indirect
	github.com/mattn/go-colorable v0.1.15 // indirect
	github.com/mattn/go-isatty v0.0.22 // indirect
	github.com/miekg/dns v1.1.72 // indirect
	github.com/mr-tron/base58 v1.3.0 // indirect
	github.com/supranational/blst v0.3.16 // indirect
	go.uber.org/mock v0.6.0 // indirect
	golang.org/x/exp v0.0.0-20260529124908-c761662dc8c9 // indirect
	golang.org/x/mod v0.36.0 // indirect
	golang.org/x/net v0.55.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
	golang.org/x/tools v0.45.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
	gopkg.in/natefinch/lumberjack.v2 v2.2.1 // indirect
)
