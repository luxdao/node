// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package proposervm

import (
	"errors"
	"testing"

	"github.com/luxfi/ids"
	"github.com/luxfi/vm/chain/blocktest"
)

func rlpEncodeBytes(b []byte) []byte {
	if len(b) == 1 && b[0] <= 0x7f {
		return []byte{b[0]}
	}
	if len(b) < 56 {
		out := make([]byte, 0, 1+len(b))
		out = append(out, byte(0x80+len(b)))
		return append(out, b...)
	}
	return nil
}

func rlpEncodeList(items ...[]byte) []byte {
	var body []byte
	for _, it := range items {
		body = append(body, it...)
	}
	if len(body) < 56 {
		out := make([]byte, 0, 1+len(body))
		out = append(out, byte(0xc0+len(body)))
		return append(out, body...)
	}
	var lenBuf []byte
	for n := len(body); n > 0; n >>= 8 {
		lenBuf = append([]byte{byte(n & 0xff)}, lenBuf...)
	}
	out := make([]byte, 0, 1+len(lenBuf)+len(body))
	out = append(out, byte(0xf7+len(lenBuf)))
	out = append(out, lenBuf...)
	return append(out, body...)
}

func makeSyntheticRLPEVMBlock(stateRoot ids.ID) []byte {
	parentHash := make([]byte, 32)
	parentHash[0] = 0x11
	ommersHash := make([]byte, 32)
	ommersHash[0] = 0x22
	coinbase := make([]byte, 20)
	coinbase[0] = 0x33
	header := rlpEncodeList(
		rlpEncodeBytes(parentHash),
		rlpEncodeBytes(ommersHash),
		rlpEncodeBytes(coinbase),
		rlpEncodeBytes(stateRoot[:]),
	)
	emptyList := rlpEncodeList()
	return rlpEncodeList(header, emptyList, emptyList)
}

type explicitStateRootBlock struct {
	blocktest.Block
	root ids.ID
}

func (b *explicitStateRootBlock) StateRoot() ids.ID { return b.root }

func TestProposerVM_VoteBindingPolicy(t *testing.T) {
	if b, err := ParseVoteBinding(""); err != nil || b != VoteBindingTransport {
		t.Fatalf("empty = (%v, %v), want transport", b, err)
	}
	if b, err := ParseVoteBinding("executed"); err != nil || b != VoteBindingExecuted {
		t.Fatalf("executed = (%v, %v), want executed", b, err)
	}
	if _, err := ParseVoteBinding("bogus"); !errors.Is(err, ErrUnknownVoteBinding) {
		t.Fatalf("bogus err = %v, want ErrUnknownVoteBinding", err)
	}

	wantRoot := ids.ID{0xde, 0xad, 0xbe, 0xef}
	for i := 4; i < ids.IDLen; i++ {
		wantRoot[i] = byte(i)
	}
	rlpBytes := makeSyntheticRLPEVMBlock(wantRoot)
	if got := ExtractEVMStateRoot(rlpBytes); got != wantRoot {
		t.Fatalf("ExtractEVMStateRoot = %s, want %s", got, wantRoot)
	}
	// Non-EVM / truncated bytes return Empty cleanly.
	for _, bad := range [][]byte{nil, {}, {0x80}, rlpBytes[:20]} {
		if got := ExtractEVMStateRoot(bad); got != ids.Empty {
			t.Fatalf("ExtractEVMStateRoot(%x) = %s, want Empty", bad, got)
		}
	}

	// Default zero Config is Transport (existing mainnet behavior unchanged).
	vmTransport := &VM{}
	innerRLP := &blocktest.Block{IDV: ids.GenerateTestID(), ParentV: ids.GenerateTestID(), HeightV: 100, BytesV: rlpBytes}
	pfbTransport := &postForkBlock{postForkCommonComponents: postForkCommonComponents{vm: vmTransport, innerBlk: innerRLP}}
	if got := pfbTransport.ExecutionStateRoot(); got != ids.Empty {
		t.Fatalf("Transport binding ExecutionStateRoot = %s, want Empty", got)
	}

	// Explicit Executed binding extracts the real EVM stateRoot from RLP block bytes.
	vmExecuted := &VM{Config: Config{VoteBinding: VoteBindingPolicy{Mode: VoteBindingExecuted}}}
	pfbExecuted := &postForkBlock{postForkCommonComponents: postForkCommonComponents{vm: vmExecuted, innerBlk: innerRLP}}
	if got := pfbExecuted.ExecutionStateRoot(); got != wantRoot {
		t.Fatalf("Executed binding (RLP) ExecutionStateRoot = %s, want %s", got, wantRoot)
	}

	// Explicit Executed binding also reads StateRoot() when exposed directly by inner block.
	directRoot := ids.GenerateTestID()
	innerDirect := &explicitStateRootBlock{
		Block: blocktest.Block{IDV: ids.GenerateTestID(), ParentV: ids.GenerateTestID(), HeightV: 100},
		root:  directRoot,
	}
	pfbDirect := &postForkBlock{postForkCommonComponents: postForkCommonComponents{vm: vmExecuted, innerBlk: innerDirect}}
	if got := pfbDirect.ExecutionStateRoot(); got != directRoot {
		t.Fatalf("Executed binding (StateRoot()) = %s, want %s", got, directRoot)
	}

	// Upgrade-gated at height 1000: height 999 is Transport (Empty), height 1000 is Executed.
	activation := uint64(1000)
	vmGated := &VM{Config: Config{VoteBinding: VoteBindingPolicy{
		Mode:             VoteBindingTransport,
		ExecutedAtHeight: &activation,
	}}}
	preInner := &blocktest.Block{IDV: ids.GenerateTestID(), ParentV: ids.GenerateTestID(), HeightV: 999, BytesV: rlpBytes}
	postInner := &blocktest.Block{IDV: ids.GenerateTestID(), ParentV: ids.GenerateTestID(), HeightV: 1000, BytesV: rlpBytes}
	preBlk := &postForkBlock{postForkCommonComponents: postForkCommonComponents{vm: vmGated, innerBlk: preInner}}
	postBlk := &postForkBlock{postForkCommonComponents: postForkCommonComponents{vm: vmGated, innerBlk: postInner}}
	if got := preBlk.ExecutionStateRoot(); got != ids.Empty {
		t.Fatalf("height 999 (pre-upgrade) ExecutionStateRoot = %s, want Empty", got)
	}
	if got := postBlk.ExecutionStateRoot(); got != wantRoot {
		t.Fatalf("height 1000 (post-upgrade) ExecutionStateRoot = %s, want %s", got, wantRoot)
	}
}
