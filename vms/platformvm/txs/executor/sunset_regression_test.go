package executor

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/luxfi/constants"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/platformvm/fx"
	"github.com/luxfi/node/vms/platformvm/pqgate"
	"github.com/luxfi/node/vms/platformvm/pqkey"
	"github.com/luxfi/node/vms/platformvm/security"
	"github.com/luxfi/node/vms/platformvm/state"
	"github.com/luxfi/node/vms/platformvm/txs"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/utxo/secp256k1fx"
)

func readyDiff(h *harness) *state.MockDiff {
	nodes, stakers := stakersFor(5)
	all := map[ids.NodeID][]byte{}
	for _, n := range nodes {
		all[n] = []byte("k")
	}
	return h.settle(h.diff(afterEnd, stakers, all), afterEnd)
}

// R1a: a classical-signed tx with NO outputs passes the sunset (vacuous allPQ).
func TestClassicalNoOutputsAfterSunsetIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	d := readyDiff(h)
	u, err := txs.NewBaseTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{h.in()}})
	require.NoError(t, err)
	tx2 := &txs.Tx{Unsigned: u}
	tx2.Creds = append(tx2.Creds, classicalCred())
	require.NoError(t, tx2.Initialize())
	// control: classical with a classical output is refused
	require.Error(t, h.run(h.baseTx(h.classicalOut(), classicalCred()), d))
	require.ErrorIs(t, h.run(tx2, d), pqgate.ErrClassicalSunset, "classical-signed, zero outputs, after a ready sunset")
}

// R1b: a classical-signed CreateNetworkTx with a classical Owner and PQ change
// passes the sunset and records a classical chain owner.
func TestClassicalCreateNetworkAfterSunsetIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	d := readyDiff(h)
	var gotOwner fx.Owner
	d.EXPECT().AddNet(gomock.Any()).AnyTimes()
	d.EXPECT().SetNetOwner(gomock.Any(), gomock.Any()).Do(func(_ ids.ID, o fx.Owner) { gotOwner = o }).AnyTimes()
	owner := &secp256k1fx.OutputOwners{Threshold: 1, Addrs: []ids.ShortID{ids.GenerateTestShortID()}}
	u, err := txs.NewCreateNetworkTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain,
		Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.pqOut()}},
		constants.PrimaryNetworkID, owner, security.Mode{RestakeParent: true}, nil, ids.Empty, nil)
	require.NoError(t, err)
	tx := &txs.Tx{Unsigned: u}
	tx.Creds = append(tx.Creds, classicalCred())
	require.NoError(t, tx.Initialize())
	require.ErrorIs(t, h.run(tx, d), pqgate.ErrClassicalSunset)
	require.Nil(t, gotOwner, "no classical chain owner is minted after the sunset")
}

// R5: a genesis-roster-bound key K (bound to X) registers again under its own
// derived NodeID: K now speaks for two NodeIDs.
func TestRosterBoundKeyDoesNotRegisterAgain(t *testing.T) {
	sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	reg, err := pqkey.Derive(testNetwork, sk)
	require.NoError(t, err)
	x := ids.GenerateTestNodeID()
	h := newHarness(t, grandfather{x: reg.Key})
	u, err := txs.NewRegisterPQKeyTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.classicalOut()}},
		reg.NodeID, reg.Key, reg.PoP, nil, nil)
	require.NoError(t, err)
	tx := &txs.Tx{Unsigned: u, Creds: []verify.Verifiable{classicalCred()}}
	require.NoError(t, tx.Initialize())
	staker := &state.Staker{NodeID: reg.NodeID, ChainID: constants.PrimaryNetworkID, Weight: 1}
	d := h.diff(midway, []*state.Staker{staker}, nil)
	d.EXPECT().GetCurrentValidator(constants.PrimaryNetworkID, reg.NodeID).Return(staker, nil)
	require.ErrorIs(t, h.run(tx, d), ErrPQKeyAlreadyBoundTo, "a key the roster binds to X never registers under another NodeID")
}
