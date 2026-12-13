// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"crypto"
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/luxfi/constants"
	"github.com/luxfi/container/iterator"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/upgrade"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/node/vms/platformvm/config"
	"github.com/luxfi/node/vms/platformvm/pqgate"
	"github.com/luxfi/node/vms/platformvm/pqkey"
	"github.com/luxfi/node/vms/platformvm/state"
	"github.com/luxfi/node/vms/platformvm/txs"
	"github.com/luxfi/node/vms/platformvm/utxo/utxomock"
	"github.com/luxfi/runtime"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

const testNetwork = 1337

var (
	tPQ     = time.Unix(1_800_000_000, 0)
	tSunset = tPQ.Add(time.Hour)

	beforePQ = tPQ.Add(-time.Second)
	midway   = tPQ.Add(time.Minute)
	afterEnd = tSunset.Add(time.Minute)
)

type zeroFee struct{}

func (zeroFee) CalculateFee(txs.UnsignedTx) (uint64, error) { return 0, nil }

type grandfather map[ids.NodeID][]byte

func (g grandfather) Key(id ids.NodeID) ([]byte, bool) { k, ok := g[id]; return k, ok }
func (g grandfather) Bound(k []byte) (ids.NodeID, bool) {
	for n, v := range g {
		if string(v) == string(k) {
			return n, true
		}
	}
	return ids.EmptyNodeID, false
}

type harness struct {
	t       *testing.T
	ctrl    *gomock.Controller
	backend *Backend
	asset   ids.ID
	chain   ids.ID
	scans   int // staker-set scans the guard has made
}

func newHarness(t *testing.T, g pqkey.Granted) *harness {
	ctrl := gomock.NewController(t)
	h := &harness{t: t, ctrl: ctrl, asset: ids.GenerateTestID(), chain: ids.GenerateTestID()}
	flow := utxomock.NewVerifier(ctrl)
	flow.EXPECT().VerifySpend(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	h.backend = &Backend{
		Config:      &config.Internal{PQSchedule: upgrade.PQSchedule{Activation: tPQ, Sunset: tSunset}, Grandfather: g},
		Runtime:     &runtime.Runtime{NetworkID: testNetwork, ChainID: h.chain, UTXOAssetID: h.asset},
		FlowChecker: flow,
	}
	return h
}

func (h *harness) diff(at time.Time, stakers []*state.Staker, keys map[ids.NodeID][]byte) *state.MockDiff {
	d := state.NewMockDiff(h.ctrl)
	d.EXPECT().GetTimestamp().Return(at).AnyTimes()
	d.EXPECT().GetCurrentStakerIterator().DoAndReturn(func() (iterator.Iterator[*state.Staker], error) {
		h.scans++
		return iterator.FromSlice(stakers...), nil
	}).AnyTimes()
	d.EXPECT().GetPQKey(gomock.Any()).DoAndReturn(func(id ids.NodeID) ([]byte, bool) { k, ok := keys[id]; return k, ok }).AnyTimes()
	d.EXPECT().PQKeyNode(gomock.Any()).DoAndReturn(func(key []byte) (ids.NodeID, bool) {
		for id, k := range keys {
			if string(k) == string(key) {
				return id, true
			}
		}
		return ids.EmptyNodeID, false
	}).AnyTimes()
	var latch *uint64
	d.EXPECT().GetPQLatch().DoAndReturn(func() (uint64, bool) {
		if latch == nil {
			return 0, false
		}
		return *latch, true
	}).AnyTimes()
	d.EXPECT().PutPQLatch(gomock.Any()).DoAndReturn(func(at uint64) {
		if latch == nil {
			latch = &at
		}
	}).AnyTimes()
	d.EXPECT().DeleteUTXO(gomock.Any()).AnyTimes()
	d.EXPECT().AddUTXO(gomock.Any()).AnyTimes()
	return d
}

// settle is the block-start step: the guard is evaluated once on d at time at.
func (h *harness) settle(d *state.MockDiff, at time.Time) *state.MockDiff {
	require.NoError(h.t, latchSunset(h.backend.Config, d, at))
	return d
}

func stakersFor(n int) ([]ids.NodeID, []*state.Staker) {
	nodes := make([]ids.NodeID, n)
	stakers := make([]*state.Staker, n)
	for i := range nodes {
		nodes[i] = ids.GenerateTestNodeID()
		stakers[i] = &state.Staker{NodeID: nodes[i], ChainID: constants.PrimaryNetworkID, Weight: 1}
	}
	return nodes, stakers
}

func (h *harness) in() *lux.TransferableInput {
	return &lux.TransferableInput{UTXOID: lux.UTXOID{TxID: ids.GenerateTestID()}, Asset: lux.Asset{ID: h.asset},
		In: &secp256k1fx.TransferInput{Amt: 10, Input: secp256k1fx.Input{SigIndices: []uint32{0}}}}
}

func (h *harness) classicalOut() *lux.TransferableOutput {
	return &lux.TransferableOutput{Asset: lux.Asset{ID: h.asset}, Out: &secp256k1fx.TransferOutput{
		Amt: 10, OutputOwners: secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}}}
}

func (h *harness) pqOut() *lux.TransferableOutput {
	sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(h.t, err)
	return &lux.TransferableOutput{Asset: lux.Asset{ID: h.asset}, Out: &mldsafx.Out{TransferOutput: &mldsafx.TransferOutput{
		Amt: 10, OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Threshold: 1, Addrs: [][]byte{sk.PublicKey.Bytes()}}}}}
}

func (h *harness) baseTx(out *lux.TransferableOutput, creds ...verify.Verifiable) *txs.Tx {
	u, err := txs.NewBaseTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{out}})
	require.NoError(h.t, err)
	tx := &txs.Tx{Unsigned: u, Creds: creds}
	require.NoError(h.t, tx.Initialize())
	return tx
}

func (h *harness) run(tx *txs.Tx, d state.Diff) error {
	_, _, _, err := StandardTx(h.backend, zeroFee{}, tx, d)
	return err
}

func classicalCred() verify.Verifiable { return &secp256k1fx.Credential{Sigs: [][65]byte{{1}}} }
func pqCred() verify.Verifiable {
	c, _ := mldsafx.NewCredential65([][]byte{make([]byte, mldsafx.MLDSA65SigLen)})
	return c
}

func TestGateBeforeActivationRefusesPQAndKeepsClassical(t *testing.T) {
	h := newHarness(t, nil)
	_, stakers := stakersFor(5)
	d := h.diff(beforePQ, stakers, nil)

	require.NoError(t, h.run(h.baseTx(h.classicalOut(), classicalCred()), d))
	require.ErrorIs(t, h.run(h.baseTx(h.classicalOut(), pqCred()), d), pqgate.ErrPQNotActive)
	require.ErrorIs(t, h.run(h.baseTx(h.pqOut(), classicalCred()), d), pqgate.ErrPQNotActive)
}

func TestGateAtActivationBothWork(t *testing.T) {
	h := newHarness(t, nil)
	_, stakers := stakersFor(5)
	d := h.diff(tPQ, stakers, nil)

	require.NoError(t, h.run(h.baseTx(h.classicalOut(), classicalCred()), d))
	require.NoError(t, h.run(h.baseTx(h.classicalOut(), pqCred()), d))
	require.NoError(t, h.run(h.baseTx(h.pqOut(), classicalCred()), d))
	require.NoError(t, h.run(h.baseTx(h.pqOut(), pqCred()), d))
}

// Both orders: a sunset that is held keeps classical alive; once the stake is
// ready the same tx is refused; and a sweep passes in both states.
func TestGateSunsetFollowsReadiness(t *testing.T) {
	h := newHarness(t, nil)
	nodes, stakers := stakersFor(5)
	classical := func() *txs.Tx { return h.baseTx(h.classicalOut(), classicalCred()) }
	sweep := func() *txs.Tx { return h.baseTx(h.pqOut(), classicalCred()) }

	none := h.settle(h.diff(afterEnd, stakers, nil), afterEnd)
	require.NoError(t, h.run(classical(), none), "nobody has a key: the guard holds the sunset")
	require.NoError(t, h.run(sweep(), none))

	four := map[ids.NodeID][]byte{}
	for _, n := range nodes[:4] {
		four[n] = []byte("k")
	}
	require.NoError(t, h.run(classical(), h.settle(h.diff(afterEnd, stakers, four), afterEnd)), "four of five keeps the seat floor short")

	all := map[ids.NodeID][]byte{}
	for _, n := range nodes {
		all[n] = []byte("k")
	}
	ready := h.settle(h.diff(afterEnd, stakers, all), afterEnd)
	require.ErrorIs(t, h.run(classical(), ready), pqgate.ErrClassicalSunset)
	require.NoError(t, h.run(sweep(), ready), "a sweep to PQ owners always passes")
	require.NoError(t, h.run(h.baseTx(h.classicalOut(), pqCred()), ready), "PQ credentials are never refused")

	// the same state, an instant earlier: classical works again
	before := h.diff(tSunset.Add(-time.Nanosecond), stakers, all)
	require.NoError(t, h.run(classical(), before))
}

func TestGateCountsGrandfatheredKeysAsReady(t *testing.T) {
	nodes, stakers := stakersFor(5)
	g := grandfather{}
	for _, n := range nodes {
		g[n] = []byte("genesis-bound")
	}
	h := newHarness(t, g)
	d := h.settle(h.diff(afterEnd, stakers, nil), afterEnd)
	require.ErrorIs(t, h.run(h.baseTx(h.classicalOut(), classicalCred()), d), pqgate.ErrClassicalSunset)

	// three bound, two registered: the merge is what counts
	h2 := newHarness(t, grandfather{nodes[0]: []byte("a"), nodes[1]: []byte("b"), nodes[2]: []byte("c")})
	reg := map[ids.NodeID][]byte{nodes[3]: []byte("d"), nodes[4]: []byte("e")}
	require.ErrorIs(t, h2.run(h2.baseTx(h2.classicalOut(), classicalCred()), h2.settle(h2.diff(afterEnd, stakers, reg), afterEnd)), pqgate.ErrClassicalSunset)
}

func TestGateIgnoresNonPrimaryStakeAndSumsDelegations(t *testing.T) {
	nodes, stakers := stakersFor(5)
	keys := map[ids.NodeID][]byte{}
	for _, n := range nodes {
		keys[n] = []byte("k")
	}
	// a chain staker with no key must not count as a seat
	stakers = append(stakers, &state.Staker{NodeID: ids.GenerateTestNodeID(), ChainID: ids.GenerateTestID(), Weight: 1000})
	// a delegation to a keyed validator adds to its weight, not a seat
	stakers = append(stakers, &state.Staker{NodeID: nodes[0], ChainID: constants.PrimaryNetworkID, Weight: 3})
	h := newHarness(t, nil)
	require.ErrorIs(t, h.run(h.baseTx(h.classicalOut(), classicalCred()), h.settle(h.diff(afterEnd, stakers, keys), afterEnd)), pqgate.ErrClassicalSunset)
}

func registration(t *testing.T, h *harness) (*txs.Tx, ids.NodeID, *pqkey.Registration) {
	c, err := staking.NewTLSCert()
	require.NoError(t, err)
	sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	reg, err := pqkey.Sign(testNetwork, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, sk)
	require.NoError(t, err)
	u, err := txs.NewRegisterPQKeyTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.classicalOut()}},
		reg.NodeID, reg.Key, reg.PoP, reg.Cert, reg.CertSig)
	require.NoError(t, err)
	tx := &txs.Tx{Unsigned: u, Creds: []verify.Verifiable{classicalCred()}}
	require.NoError(t, tx.Initialize())
	return tx, reg.NodeID, reg
}

func TestRegisterPQKeyNamesTheClause(t *testing.T) {
	h := newHarness(t, nil)
	tx, node, reg := registration(t, h)
	staker := &state.Staker{NodeID: node, ChainID: constants.PrimaryNetworkID, Weight: 1}

	t.Run("before activation", func(t *testing.T) {
		require.ErrorIs(t, h.run(tx, h.diff(beforePQ, []*state.Staker{staker}, nil)), pqgate.ErrPQNotActive)
	})
	t.Run("not a staker", func(t *testing.T) {
		d := state.NewMockDiff(h.ctrl)
		d.EXPECT().GetTimestamp().Return(midway).AnyTimes()
		d.EXPECT().DeleteUTXO(gomock.Any()).AnyTimes()
		d.EXPECT().GetCurrentValidator(constants.PrimaryNetworkID, node).Return(nil, ErrPQKeyNotAStaker)
		require.ErrorIs(t, h.run(tx, d), ErrPQKeyNotAStaker)
	})
	t.Run("key already held", func(t *testing.T) {
		d := h.diff(midway, []*state.Staker{staker}, map[ids.NodeID][]byte{node: []byte("old")})
		d.EXPECT().GetCurrentValidator(constants.PrimaryNetworkID, node).Return(staker, nil)
		require.ErrorIs(t, h.run(tx, d), ErrPQKeyAlreadyHeld)
	})
	t.Run("key bound to another node", func(t *testing.T) {
		d := h.diff(midway, []*state.Staker{staker}, map[ids.NodeID][]byte{ids.GenerateTestNodeID(): reg.Key})
		d.EXPECT().GetCurrentValidator(constants.PrimaryNetworkID, node).Return(staker, nil)
		require.ErrorIs(t, h.run(tx, d), ErrPQKeyAlreadyBoundTo)
	})
	t.Run("registers", func(t *testing.T) {
		d := h.diff(midway, []*state.Staker{staker}, nil)
		d.EXPECT().GetCurrentValidator(constants.PrimaryNetworkID, node).Return(staker, nil)
		d.EXPECT().PutPQKey(node, reg.Key)
		require.NoError(t, h.run(tx, d))
	})
	t.Run("bad proof", func(t *testing.T) {
		bad, err := txs.NewRegisterPQKeyTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.classicalOut()}},
			node, reg.Key, make([]byte, pqkey.PoPLen), reg.Cert, reg.CertSig)
		require.NoError(t, err)
		btx := &txs.Tx{Unsigned: bad, Creds: []verify.Verifiable{classicalCred()}}
		require.NoError(t, btx.Initialize())
		require.ErrorIs(t, h.run(btx, h.diff(midway, []*state.Staker{staker}, nil)), pqkey.ErrBadPoP)
	})
}

func TestRegisterDerivedNodeIDNamesTheClause(t *testing.T) {
	h := newHarness(t, nil)
	sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	reg, err := pqkey.Derive(testNetwork, sk)
	require.NoError(t, err)
	build := func(cert, certSig []byte) *txs.Tx {
		u, err := txs.NewRegisterPQKeyTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.classicalOut()}},
			reg.NodeID, reg.Key, reg.PoP, cert, certSig)
		require.NoError(t, err)
		tx := &txs.Tx{Unsigned: u, Creds: []verify.Verifiable{classicalCred()}}
		require.NoError(t, tx.Initialize())
		return tx
	}
	staker := &state.Staker{NodeID: reg.NodeID, ChainID: constants.PrimaryNetworkID, Weight: 1}

	d := h.diff(midway, []*state.Staker{staker}, nil)
	d.EXPECT().GetCurrentValidator(constants.PrimaryNetworkID, reg.NodeID).Return(staker, nil)
	d.EXPECT().PutPQKey(reg.NodeID, reg.Key)
	require.NoError(t, h.run(build(nil, nil), d), "a derived staker registers with the proof alone")

	c, err := staking.NewTLSCert()
	require.NoError(t, err)
	require.ErrorIs(t, h.run(build(c.Leaf.Raw, []byte{1}), h.diff(midway, []*state.Staker{staker}, nil)), pqkey.ErrMixedBinding)
	require.ErrorIs(t, h.run(build(c.Leaf.Raw, nil), h.diff(midway, []*state.Staker{staker}, nil)), txs.ErrPartialCertificate)
}
