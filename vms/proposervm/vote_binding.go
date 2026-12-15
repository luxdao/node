// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// vote_binding.go — canonical VoteBinding policy for proposervm blocks.
//
// Existing Go/proposervm mainnets sign Transport bindings
// (ExecutionStateRoot == ids.Empty). Executed binding populates
// ExecutionStateRoot with the inner VM's post-execution state root so
// divergent execution cannot form a quorum.
//
// Zero-value VoteBindingPolicy is Transport at all heights, preserving 100%
// byte-identical vote preimages for existing networks until explicitly
// configured or activated at ExecutedAtHeight.
package proposervm

import (
	"errors"
	"fmt"
	"strings"

	"github.com/luxfi/ids"
	chain "github.com/luxfi/vm/chain"
)

// ErrUnknownVoteBinding is returned when parsing an unknown VoteBinding string.
var ErrUnknownVoteBinding = errors.New("proposervm: unknown vote binding mode (expected \"transport\" or \"executed\")")

// VoteBinding selects whether proposervm exposes ids.Empty (Transport) or the
// inner block's post-execution state root (Executed) to consensus.
type VoteBinding uint8

const (
	// VoteBindingTransport leaves ExecutionStateRoot as ids.Empty ([0;32]).
	// Canonical default for existing Go/proposervm mainnets and testnets.
	VoteBindingTransport VoteBinding = iota
	// VoteBindingExecuted exposes the inner VM's post-execution state root.
	VoteBindingExecuted
)

// String returns the canonical lowercase config/wire name.
func (b VoteBinding) String() string {
	switch b {
	case VoteBindingTransport:
		return "transport"
	case VoteBindingExecuted:
		return "executed"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(b))
	}
}

// ParseVoteBinding parses "transport" (or "") / "executed" case-insensitively.
func ParseVoteBinding(s string) (VoteBinding, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "transport":
		return VoteBindingTransport, nil
	case "executed":
		return VoteBindingExecuted, nil
	default:
		return VoteBindingTransport, fmt.Errorf("%w: %q", ErrUnknownVoteBinding, s)
	}
}

// VoteBindingPolicy determines the effective VoteBinding at any block height.
// The zero value is Transport at all heights (backward-safe default).
type VoteBindingPolicy struct {
	Mode             VoteBinding `json:"mode"`
	ExecutedAtHeight *uint64     `json:"executedAtHeight,omitempty"`
}

// Effective returns the active VoteBinding at the given block height.
func (p VoteBindingPolicy) Effective(height uint64) VoteBinding {
	if p.Mode == VoteBindingExecuted {
		return VoteBindingExecuted
	}
	if p.ExecutedAtHeight != nil && height >= *p.ExecutedAtHeight {
		return VoteBindingExecuted
	}
	return VoteBindingTransport
}

type executionStateRootBlock interface {
	ExecutionStateRoot() ids.ID
}

type stateRootBlock interface {
	StateRoot() ids.ID
}

// innerExecutionStateRoot extracts the post-execution state root from an inner
// VM block: first via optional ExecutionStateRoot()/StateRoot() methods, then
// by decoding the 4th RLP header field (stateRoot) from EVM block bytes.
// Non-EVM blocks without an explicit root method return ids.Empty.
func innerExecutionStateRoot(inner chain.Block) ids.ID {
	if inner == nil {
		return ids.Empty
	}
	if b, ok := inner.(executionStateRootBlock); ok {
		if root := b.ExecutionStateRoot(); root != ids.Empty {
			return root
		}
	}
	if b, ok := inner.(stateRootBlock); ok {
		if root := b.StateRoot(); root != ids.Empty {
			return root
		}
	}
	return ExtractEVMStateRoot(inner.Bytes())
}

// ExtractEVMStateRoot parses an RLP-encoded EVM block ([header, ...]) and
// returns header.stateRoot (the 4th header field: parentHash, ommersHash,
// beneficiary, stateRoot). Returns ids.Empty for non-EVM or malformed bytes.
// Matches Rust plugin::state_root_of and C++ plugin::state_root_of byte-for-byte.
func ExtractEVMStateRoot(bytes []byte) ids.ID {
	outerPayload, _, outerList, ok := rlpSplit(bytes)
	if !ok || !outerList {
		return ids.Empty
	}
	headerPayload, _, headerList, ok := rlpSplit(outerPayload)
	if !ok || !headerList {
		return ids.Empty
	}
	rest := headerPayload
	for i := 0; i < 3; i++ {
		_, next, _, ok := rlpSplit(rest)
		if !ok {
			return ids.Empty
		}
		rest = next
	}
	rootPayload, _, rootList, ok := rlpSplit(rest)
	if !ok || rootList || len(rootPayload) != ids.IDLen {
		return ids.Empty
	}
	var root ids.ID
	copy(root[:], rootPayload)
	return root
}

// rlpSplit decodes a single canonical RLP item at the head of in.
func rlpSplit(in []byte) (payload, rest []byte, isList, ok bool) {
	if len(in) == 0 {
		return nil, nil, false, false
	}
	b := in[0]
	switch {
	case b <= 0x7f:
		return in[:1], in[1:], false, true
	case b <= 0xb7:
		n := int(b - 0x80)
		if len(in)-1 < n {
			return nil, nil, false, false
		}
		if n == 1 && in[1] <= 0x7f {
			return nil, nil, false, false
		}
		return in[1 : 1+n], in[1+n:], false, true
	case b <= 0xbf:
		lenBytes := int(b - 0xb7)
		n, ok := rlpLongLen(in[1:], lenBytes)
		if !ok || uint64(len(in)-1-lenBytes) < n {
			return nil, nil, false, false
		}
		start := 1 + lenBytes
		end := start + int(n)
		return in[start:end], in[end:], false, true
	case b <= 0xf7:
		n := int(b - 0xc0)
		if len(in)-1 < n {
			return nil, nil, false, false
		}
		return in[1 : 1+n], in[1+n:], true, true
	default:
		lenBytes := int(b - 0xf7)
		n, ok := rlpLongLen(in[1:], lenBytes)
		if !ok || uint64(len(in)-1-lenBytes) < n {
			return nil, nil, false, false
		}
		start := 1 + lenBytes
		end := start + int(n)
		return in[start:end], in[end:], true, true
	}
}

func rlpLongLen(b []byte, lenBytes int) (uint64, bool) {
	if lenBytes <= 0 || lenBytes > 8 || len(b) < lenBytes {
		return 0, false
	}
	if b[0] == 0 {
		return 0, false // non-minimal length
	}
	var n uint64
	for i := 0; i < lenBytes; i++ {
		n = (n << 8) | uint64(b[i])
	}
	if n < 56 {
		return 0, false // should have used short form
	}
	return n, true
}
