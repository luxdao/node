// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/luxfi/constants"
	"github.com/luxfi/crypto/bls"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/node/vms/platformvm/fx"
	"github.com/luxfi/node/vms/platformvm/owner"
	"github.com/luxfi/node/vms/platformvm/pqgate"
	"github.com/luxfi/node/vms/platformvm/security"
	"github.com/luxfi/node/vms/platformvm/signer"
	"github.com/luxfi/node/vms/platformvm/state"
	"github.com/luxfi/node/vms/platformvm/txs"
	"github.com/luxfi/node/vms/platformvm/warp"
	"github.com/luxfi/node/vms/platformvm/warp/message"
	"github.com/luxfi/node/vms/platformvm/warp/payload"
	"github.com/luxfi/timer/mockable"
	"github.com/luxfi/util"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

type testVM struct{ clk mockable.Clock }

func (v *testVM) Clock() *mockable.Clock { return &v.clk }
func (v *testVM) Logger() log.Logger     { return log.NewNoOpLogger() }

const pqSignCtx = "lux-x-chain-utxo-v1"

func pqOwner(t *testing.T) (*mldsafx.Owners, *mldsa.PrivateKey) {
	t.Helper()
	sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	return &mldsafx.Owners{OutputOwners: mldsafx.OutputOwners{
		Level: mldsafx.SecLevelMLDSA65, Threshold: 1, Addrs: [][]byte{sk.PublicKey.Bytes()},
	}}, sk
}

func classicalOwner() *secp256k1fx.OutputOwners {
	return &secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}
}

// useMux installs the real feature extensions; with verified false they check
// thresholds and indices but not signatures, as while bootstrapping.
func (h *harness) useMux(verified bool) {
	m := &fx.Mux{}
	require.NoError(h.t, m.Initialize(&testVM{}))
	if verified {
		require.NoError(h.t, m.Bootstrapped())
	}
	h.backend.Fx = m
	h.backend.Bootstrapped = &utils.Atomic[bool]{}
	h.backend.Bootstrapped.Set(true)
}

func (h *harness) createNetwork(o fx.Owner, out *lux.TransferableOutput, creds ...verify.Verifiable) *txs.Tx {
	u, err := txs.NewCreateNetworkTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain,
		Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{out}},
		constants.PrimaryNetworkID, o, security.Mode{RestakeParent: true}, nil, ids.Empty, nil)
	require.NoError(h.t, err)
	tx := &txs.Tx{Unsigned: u, Creds: creds}
	require.NoError(h.t, tx.Initialize())
	return tx
}

func (h *harness) transferOwnership(chain ids.ID, auth verify.Verifiable, o fx.Owner, creds ...verify.Verifiable) *txs.Tx {
	u, err := txs.NewTransferChainOwnershipTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain,
		Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.pqOut()}}, chain, auth, o)
	require.NoError(h.t, err)
	tx := &txs.Tx{Unsigned: u, Creds: creds}
	require.NoError(h.t, tx.Initialize())
	return tx
}

func signPQ(t *testing.T, sk *mldsa.PrivateKey, tx *txs.Tx) verify.Verifiable {
	t.Helper()
	sig, err := sk.SignCtx(rand.Reader, tx.Unsigned.Bytes(), []byte(pqSignCtx))
	require.NoError(t, err)
	c, err := mldsafx.NewCredential65([][]byte{sig})
	require.NoError(t, err)
	return c
}

func netState(d *state.MockDiff, got *fx.Owner) {
	d.EXPECT().AddNet(gomock.Any()).AnyTimes()
	d.EXPECT().SetNetOwner(gomock.Any(), gomock.Any()).Do(func(_ ids.ID, o fx.Owner) { *got = o }).AnyTimes()
}

// Before T_pq the classical owner types work and a PQ owner is refused; from
// T_pq the owner a new tx names must be post-quantum, whoever signs it.
func TestNewOwnerMustBePostQuantumFromActivation(t *testing.T) {
	h := newHarness(t, nil)
	_, stakers := stakersFor(5)
	pq, _ := pqOwner(t)

	var got fx.Owner
	d := h.diff(beforePQ, stakers, nil)
	netState(d, &got)
	require.NoError(t, h.run(h.createNetwork(classicalOwner(), h.classicalOut(), classicalCred()), d), "classical owner before T_pq")
	require.IsType(t, &secp256k1fx.OutputOwners{}, got)
	require.ErrorIs(t, h.run(h.createNetwork(pq, h.classicalOut(), classicalCred()), h.diff(beforePQ, stakers, nil)), pqgate.ErrPQNotActive)

	for name, cred := range map[string]verify.Verifiable{"classical-signed": classicalCred(), "pq-signed": pqCred()} {
		require.ErrorIs(t, h.run(h.createNetwork(classicalOwner(), h.classicalOut(), cred), h.diff(midway, stakers, nil)), pqgate.ErrClassicalOwner, name)
	}

	got = nil
	d = h.diff(midway, stakers, nil)
	netState(d, &got)
	require.NoError(t, h.run(h.createNetwork(pq, h.classicalOut(), classicalCred()), d), "PQ owner from T_pq")
	require.IsType(t, &mldsafx.Owners{}, got)
}

// After the sunset nothing creates a classical owner or output, PQ-signed or
// not; a held sunset keeps the classical paths open.
func TestSunsetCreatesNoClassicalOwnerOrOutput(t *testing.T) {
	h := newHarness(t, nil)
	pq, _ := pqOwner(t)

	var got fx.Owner
	d := readyDiff(h)
	netState(d, &got)
	require.NoError(t, h.run(h.createNetwork(pq, h.pqOut(), pqCred()), d), "PQ owner, PQ output")

	require.ErrorIs(t, h.run(h.createNetwork(pq, h.classicalOut(), pqCred()), readyDiff(h)), pqgate.ErrClassicalCreated, "PQ-signed, classical change")
	require.ErrorIs(t, h.run(h.createNetwork(classicalOwner(), h.pqOut(), pqCred()), readyDiff(h)), pqgate.ErrClassicalOwner, "PQ-signed, classical owner")
	require.ErrorIs(t, h.run(h.baseTx(h.classicalOut(), pqCred()), readyDiff(h)), pqgate.ErrClassicalCreated, "PQ-signed base tx, classical output")

	_, stakers := stakersFor(5)
	held := h.diff(afterEnd, stakers, nil)
	require.NoError(t, h.run(h.baseTx(h.classicalOut(), pqCred()), held), "the readiness guard holds the sunset")
}

// A classical stake output is a created output too.
func TestSunsetRefusesAClassicalStakeOutput(t *testing.T) {
	h := newHarness(t, nil)
	pq, _ := pqOwner(t)
	u, err := txs.NewAddPermissionlessValidatorTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain,
		Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.pqOut()}},
		txs.Validator{NodeID: ids.GenerateTestNodeID(), End: 100, Wght: 10}, constants.PrimaryNetworkID, &signer.Empty{},
		[]*lux.TransferableOutput{h.classicalOut()}, pq, pq, 0)
	require.NoError(t, err)
	tx := &txs.Tx{Unsigned: u, Creds: []verify.Verifiable{pqCred()}}
	require.NoError(t, tx.Initialize())
	require.ErrorIs(t, h.run(tx, readyDiff(h)), pqgate.ErrClassicalCreated)
}

// The chain owner moves from a classical key to a PQ owner, then between PQ
// owners; the authorization is the current owner's own scheme.
func TestChainOwnershipMovesToAPostQuantumOwner(t *testing.T) {
	_, stakers := stakersFor(5)
	chain := ids.GenerateTestID()
	first, firstKey := pqOwner(t)
	second, _ := pqOwner(t)
	_, strangerKey := pqOwner(t)

	t.Run("classical owner hands the chain to a PQ owner", func(t *testing.T) {
		h := newHarness(t, nil)
		h.useMux(false)
		var got fx.Owner
		d := h.diff(midway, stakers, nil)
		d.EXPECT().GetNetOwner(chain).Return(classicalOwner(), nil)
		d.EXPECT().SetNetOwner(chain, gomock.Any()).Do(func(_ ids.ID, o fx.Owner) { got = o })
		tx := h.transferOwnership(chain, &secp256k1fx.Input{SigIndices: []uint32{0}}, first, classicalCred())
		require.NoError(t, h.run(tx, d))
		require.IsType(t, &mldsafx.Owners{}, got)
	})

	h := newHarness(t, nil)
	h.useMux(true)
	pqAuth := &mldsafx.Input{SigIndices: []uint32{0}}
	build := func(o fx.Owner) *txs.Tx {
		u, err := txs.NewTransferChainOwnershipTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain,
			Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.pqOut()}}, chain, pqAuth, o)
		require.NoError(t, err)
		return &txs.Tx{Unsigned: u}
	}
	run := func(tx *txs.Tx, cred func(*txs.Tx) verify.Verifiable, d *state.MockDiff) error {
		tx.Creds = []verify.Verifiable{cred(tx)}
		require.NoError(t, tx.Initialize())
		return h.run(tx, d)
	}

	t.Run("PQ owner hands the chain to another PQ owner", func(t *testing.T) {
		var got fx.Owner
		d := h.diff(midway, stakers, nil)
		d.EXPECT().GetNetOwner(chain).Return(first, nil)
		d.EXPECT().SetNetOwner(chain, gomock.Any()).Do(func(_ ids.ID, o fx.Owner) { got = o })
		require.NoError(t, run(build(second), func(tx *txs.Tx) verify.Verifiable { return signPQ(t, firstKey, tx) }, d))
		require.Equal(t, second, got)
	})
	t.Run("a key that is not the owner cannot move the chain", func(t *testing.T) {
		d := h.diff(midway, stakers, nil)
		d.EXPECT().GetNetOwner(chain).Return(first, nil)
		require.ErrorIs(t, run(build(second), func(tx *txs.Tx) verify.Verifiable { return signPQ(t, strangerKey, tx) }, d), errUnauthorizedModification)
	})
	t.Run("a classical credential cannot move a PQ chain", func(t *testing.T) {
		d := h.diff(midway, stakers, nil)
		d.EXPECT().GetNetOwner(chain).Return(first, nil)
		require.ErrorIs(t, run(build(second), func(*txs.Tx) verify.Verifiable { return classicalCred() }, d), errUnauthorizedModification)
	})
	t.Run("a classical owner cannot be named once PQ is active", func(t *testing.T) {
		d := h.diff(midway, stakers, nil)
		require.ErrorIs(t, run(build(classicalOwner()), func(tx *txs.Tx) verify.Verifiable { return signPQ(t, firstKey, tx) }, d), pqgate.ErrClassicalOwner)
	})
}

// A registration names its owners in the warp message, outside Outputs().
func TestRegistrationOwnersAreSeenByTheGate(t *testing.T) {
	h := newHarness(t, nil)
	pqRem, _ := pqOwner(t)
	pqDis, _ := pqOwner(t)
	wire := func(o fx.Owner) message.PChainOwner {
		th, _, cells, err := owner.Wire(o)
		require.NoError(t, err)
		return message.PChainOwner{Threshold: th, Addresses: cells}
	}
	register := func(rem, dis message.PChainOwner) *txs.Tx {
		reg, err := message.NewRegisterL1Validator(ids.GenerateTestID(), ids.GenerateTestNodeID(), [bls.PublicKeyLen]byte{1}, 10, rem, dis, 1)
		require.NoError(t, err)
		call, err := payload.NewAddressedCall([]byte("src"), reg.Bytes())
		require.NoError(t, err)
		um, err := warp.NewUnsignedMessage(testNetwork, ids.GenerateTestID(), call.Bytes())
		require.NoError(t, err)
		wm, err := warp.NewMessage(um, &warp.BitSetSignature{Signers: []byte{1}})
		require.NoError(t, err)
		u, err := txs.NewRegisterL1ValidatorTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain,
			Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.pqOut()}}, 0, [bls.SignatureLen]byte{}, wm.Bytes())
		require.NoError(t, err)
		tx := &txs.Tx{Unsigned: u, Creds: []verify.Verifiable{pqCred()}}
		require.NoError(t, tx.Initialize())
		return tx
	}
	_, stakers := stakersFor(5)

	owners, err := namedOwners(register(wire(pqRem), wire(pqDis)).Unsigned)
	require.NoError(t, err)
	require.Len(t, owners, 2)

	classical := message.PChainOwner{Threshold: 1, Addresses: []ids.ShortID{ids.GenerateTestShortID()}}
	for name, tx := range map[string]*txs.Tx{
		"classical remaining-balance owner": register(classical, wire(pqDis)),
		"classical deactivation owner":      register(wire(pqRem), classical),
	} {
		require.ErrorIs(t, h.run(tx, h.diff(midway, stakers, nil)), pqgate.ErrClassicalOwner, name)
	}
}

func (h *harness) l1Diff(at func(*harness) *state.MockDiff, v state.L1Validator, id ids.ID) *state.MockDiff {
	d := at(h)
	d.EXPECT().GetL1Validator(id).Return(v, nil).AnyTimes()
	d.EXPECT().NumActiveL1Validators().Return(0).AnyTimes()
	d.EXPECT().GetAccruedFees().Return(uint64(5)).AnyTimes()
	d.EXPECT().PutL1Validator(gomock.Any()).Return(nil).AnyTimes()
	return d
}

func (h *harness) increase(id ids.ID, creds ...verify.Verifiable) *txs.Tx {
	u, err := txs.NewIncreaseL1ValidatorBalanceTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain,
		Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.pqOut()}}, id, 1)
	require.NoError(h.t, err)
	tx := &txs.Tx{Unsigned: u, Creds: creds}
	require.NoError(h.t, tx.Initialize())
	return tx
}

// PQ funds cannot be parked in a validator whose refund goes to a classical
// owner once the sunset is in effect; before it, they can.
func TestIncreaseBalanceRefusesAClassicalRefundOwnerAfterSunset(t *testing.T) {
	h := newHarness(t, nil)
	id := ids.GenerateTestID()
	blob := func(o fx.Owner) []byte {
		b, err := txs.MarshalOwner(o)
		require.NoError(t, err)
		return b
	}
	pq, _ := pqOwner(t)
	classical := state.L1Validator{ValidationID: id, RemainingBalanceOwner: blob(classicalOwner()), DeactivationOwner: blob(classicalOwner()), EndAccumulatedFee: 9}
	post := state.L1Validator{ValidationID: id, RemainingBalanceOwner: blob(pq), DeactivationOwner: blob(pq), EndAccumulatedFee: 9}

	ready := func(h *harness) *state.MockDiff { return readyDiff(h) }
	require.ErrorIs(t, h.run(h.increase(id, pqCred()), h.l1Diff(ready, classical, id)), pqgate.ErrClassicalCreated)
	require.NoError(t, h.run(h.increase(id, pqCred()), h.l1Diff(ready, post, id)))

	_, stakers := stakersFor(5)
	window := func(h *harness) *state.MockDiff { return h.diff(midway, stakers, nil) }
	require.NoError(t, h.run(h.increase(id, pqCred()), h.l1Diff(window, classical, id)), "before the sunset a classical refund owner may be topped up")

	held := func(h *harness) *state.MockDiff { return h.diff(afterEnd, stakers, nil) }
	require.NoError(t, h.run(h.increase(id, pqCred()), h.l1Diff(held, classical, id)), "a held sunset keeps the classical owner open")
}

// A PQ deactivation owner authorizes the disable, and the refund is a PQ output.
func TestDisableL1ValidatorByAPostQuantumOwnerRefundsToThePostQuantumOwner(t *testing.T) {
	h := newHarness(t, nil)
	h.useMux(true)
	id := ids.GenerateTestID()
	deac, deacKey := pqOwner(t)
	rem, _ := pqOwner(t)
	blob := func(o fx.Owner) []byte {
		b, err := txs.MarshalOwner(o)
		require.NoError(t, err)
		return b
	}
	v := state.L1Validator{ValidationID: id, RemainingBalanceOwner: blob(rem), DeactivationOwner: blob(deac), EndAccumulatedFee: 9}

	u, err := txs.NewDisableL1ValidatorTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain,
		Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.pqOut()}}, id, &mldsafx.Input{SigIndices: []uint32{0}})
	require.NoError(t, err)
	tx := &txs.Tx{Unsigned: u}
	tx.Creds = []verify.Verifiable{signPQ(t, deacKey, tx)}
	require.NoError(t, tx.Initialize())

	d := h.l1Diff(func(h *harness) *state.MockDiff { return readyDiff(h) }, v, id)
	require.NoError(t, h.run(tx, d))
	require.NotEmpty(t, h.added)
	refund := h.added[len(h.added)-1]
	out, ok := mldsafx.Unwrap(refund.Out)
	require.True(t, ok, "the refund is owned by the PQ remaining-balance owner")
	require.Equal(t, uint64(4), out.Amt)
	require.Equal(t, rem.Addrs, out.Addrs)

	// the wrong deactivation key is refused
	_, other := pqOwner(t)
	bad := &txs.Tx{Unsigned: u}
	bad.Creds = []verify.Verifiable{signPQ(t, other, bad)}
	require.NoError(t, bad.Initialize())
	require.ErrorIs(t, h.run(bad, h.l1Diff(func(h *harness) *state.MockDiff { return readyDiff(h) }, v, id)), errUnauthorizedModification)
}

// A staker admitted before T_pq keeps its classical owners: the sunset does not
// stop the protocol paying its stake and reward out, and the classical key
// sweeps both to PQ owners and to nothing else.
func TestClassicalStakerPayoutsSweepToPostQuantumAfterSunset(t *testing.T) {
	h := newHarness(t, nil)
	h.useMux(false)
	staker := classicalOwner()
	stake := h.classicalOut()
	u, err := txs.NewAddPermissionlessValidatorTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain},
		txs.Validator{NodeID: ids.GenerateTestNodeID(), End: 100, Wght: 10}, constants.PrimaryNetworkID, &signer.Empty{},
		[]*lux.TransferableOutput{stake}, staker, staker, 0)
	require.NoError(t, err)

	commit, abort := h.diff(afterEnd, nil, nil), h.diff(afterEnd, nil, nil)
	commit.EXPECT().AddRewardUTXO(gomock.Any(), gomock.Any()).AnyTimes()
	commit.EXPECT().GetDelegateeReward(gomock.Any(), gomock.Any()).Return(uint64(0), nil).AnyTimes()
	e := &proposalTxExecutor{backend: h.backend, tx: &txs.Tx{Unsigned: u}, onCommitState: commit, onAbortState: abort}
	require.NoError(t, e.rewardValidatorTx(u, &state.Staker{TxID: ids.GenerateTestID(), PotentialReward: 7, ChainID: constants.PrimaryNetworkID}))

	var reward, refunded *lux.UTXO
	for _, utxo := range h.added {
		if _, ok := utxo.Out.(*secp256k1fx.TransferOutput); !ok {
			continue
		}
		if utxo.Out.(*secp256k1fx.TransferOutput).Amt == 7 {
			reward = utxo
		} else {
			refunded = utxo
		}
	}
	require.NotNil(t, reward, "the reward is paid to the classical owner after the sunset")
	require.NotNil(t, refunded, "the stake is returned to the classical owner after the sunset")

	spend := func(from *lux.UTXO, out *lux.TransferableOutput) *txs.Tx {
		in := &lux.TransferableInput{UTXOID: from.UTXOID, Asset: from.Asset,
			In: &secp256k1fx.TransferInput{Amt: from.Out.(*secp256k1fx.TransferOutput).Amt, Input: secp256k1fx.Input{SigIndices: []uint32{0}}}}
		u, err := txs.NewBaseTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{in}, Outs: []*lux.TransferableOutput{out}})
		require.NoError(t, err)
		tx := &txs.Tx{Unsigned: u, Creds: []verify.Verifiable{classicalCred()}}
		require.NoError(t, tx.Initialize())
		return tx
	}
	for _, utxo := range []*lux.UTXO{reward, refunded} {
		require.NoError(t, h.run(spend(utxo, h.pqOut()), readyDiff(h)), "classical sweep to a PQ owner")
		require.ErrorIs(t, h.run(spend(utxo, h.classicalOut()), readyDiff(h)), pqgate.ErrClassicalSunset, "classical to classical stays refused")
	}
}
