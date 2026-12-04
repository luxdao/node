// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package network

import (
	"context"
	"errors"
	"testing"
	"time"

	"lux.network/metric"
	"lux.network/mock/gomock"
	"github.com/stretchr/testify/require"

	consensustest "lux.network/consensus/test/helpers"
	"lux.network/crypto/bls"
	"lux.network/ids"
	"lux.network/log"
	"lux.network/math/set"
	"lux.network/node/vms/platformvm/config"
	"lux.network/node/vms/platformvm/txs"
	"lux.network/node/vms/txs/mempool"
	lux "lux.network/utxo"
	"lux.network/utxo/secp256k1fx"
	validators "lux.network/validators"
	"lux.network/warp"

	pmempool "lux.network/node/vms/platformvm/txs/mempool"
)

// newBaseTx builds an empty spending tx backed by a real zap buffer. P-chain
// txs are struct-is-wire: an un-constructed &txs.BaseTx{} has a nil buffer and
// panics the moment the mempool reads its inputs/outputs, so tests that hand a
// tx to the mempool must build it through the constructor.
func newBaseTx(tb testing.TB) *txs.BaseTx {
	tb.Helper()
	tx, err := txs.NewBaseTx(&lux.BaseTx{})
	require.NoError(tb, err)
	return tx
}

// newConflictTx builds a spending tx consuming a single (zero) UTXO. Two such
// txs consume the same input ID, so the second to reach the mempool conflicts
// with the first — exercising the conflict-detection path.
func newConflictTx(tb testing.TB, txID ids.ID) *txs.Tx {
	tb.Helper()
	unsigned, err := txs.NewBaseTx(&lux.BaseTx{
		Ins: []*lux.TransferableInput{
			{
				UTXOID: lux.UTXOID{},
				Asset:  lux.Asset{ID: ids.Empty},
				In: &secp256k1fx.TransferInput{
					Amt:   1,
					Input: secp256k1fx.Input{SigIndices: []uint32{0}},
				},
			},
		},
	})
	require.NoError(tb, err)
	return &txs.Tx{Unsigned: unsigned, TxID: txID}
}

// testSender implements warp.Sender for testing with optional call tracking
type testSender struct {
	sendGossipCalled bool
}

var _ warp.Sender = (*testSender)(nil)

func (t *testSender) SendRequest(ctx context.Context, nodeIDs set.Set[ids.NodeID], requestID uint32, requestBytes []byte) error {
	return nil
}

func (t *testSender) SendResponse(ctx context.Context, nodeID ids.NodeID, requestID uint32, responseBytes []byte) error {
	return nil
}

func (t *testSender) SendError(ctx context.Context, nodeID ids.NodeID, requestID uint32, errorCode int32, errorMessage string) error {
	return nil
}

func (t *testSender) SendGossip(ctx context.Context, config warp.SendConfig, gossipBytes []byte) error {
	t.sendGossipCalled = true
	return nil
}

var (
	errTest = errors.New("test error")

	testConfig = config.Network{
		MaxValidatorSetStaleness:                    time.Second,
		TargetGossipSize:                            1,
		PushGossipNumValidators:                     1,
		PushGossipNumPeers:                          0,
		PushRegossipNumValidators:                   1,
		PushRegossipNumPeers:                        0,
		PushGossipDiscardedCacheSize:                1,
		PushGossipMaxRegossipFrequency:              time.Second,
		PushGossipFrequency:                         time.Second,
		PullGossipPollSize:                          1,
		PullGossipFrequency:                         time.Second,
		PullGossipThrottlingPeriod:                  time.Second,
		PullGossipThrottlingLimit:                   1,
		ExpectedBloomFilterElements:                 10,
		ExpectedBloomFilterFalsePositiveProbability: .1,
		MaxBloomFilterFalsePositiveProbability:      .5,
	}
)

// mockValidatorState implements validators.State for testing
type mockValidatorState struct {
	height     uint64
	validators map[ids.NodeID]*validators.GetValidatorOutput
}

func (m *mockValidatorState) GetMinimumHeight(ctx context.Context) (uint64, error) {
	return 0, nil
}

func (m *mockValidatorState) GetCurrentHeight(ctx context.Context) (uint64, error) {
	return m.height, nil
}

func (m *mockValidatorState) GetValidatorSet(
	ctx context.Context,
	height uint64,
	netID ids.ID,
) (map[ids.NodeID]*validators.GetValidatorOutput, error) {
	return m.validators, nil
}

func (m *mockValidatorState) GetCurrentValidators(
	ctx context.Context,
	height uint64,
	netID ids.ID,
) (map[ids.NodeID]*validators.GetValidatorOutput, error) {
	return m.validators, nil
}

// GetCurrentValidatorOutput represents a validator output
type GetCurrentValidatorOutput struct {
	NodeID    ids.NodeID
	PublicKey *bls.PublicKey
	Weight    uint64
}

func (m *mockValidatorState) GetCurrentValidatorSet(
	ctx context.Context,
	netID ids.ID,
) (map[ids.ID]*GetCurrentValidatorOutput, uint64, error) {
	// Not used in this test
	return nil, m.height, nil
}

func (m *mockValidatorState) GetWarpValidatorSet(
	ctx context.Context,
	height uint64,
	netID ids.ID,
) (*validators.WarpSet, error) {
	// Not used in this test
	return nil, nil
}

func (m *mockValidatorState) GetWarpValidatorSets(
	ctx context.Context,
	heights []uint64,
	netIDs []ids.ID,
) (map[ids.ID]map[uint64]*validators.WarpSet, error) {
	// Not used in this test
	return nil, nil
}

func (m *mockValidatorState) GetChainID(netID ids.ID) (ids.ID, error) {
	return ids.Empty, nil
}

func (m *mockValidatorState) GetNetworkID(chainID ids.ID) (ids.ID, error) {
	return ids.Empty, nil
}

var _ TxVerifier = (*testTxVerifier)(nil)

type testTxVerifier struct {
	err error
}

func (t testTxVerifier) VerifyTx(*txs.Tx) error {
	return t.err
}

func TestNetworkIssueTxFromRPC(t *testing.T) {
	type test struct {
		name          string
		mempool       *pmempool.Mempool
		txVerifier    testTxVerifier
		appSenderFunc func(*gomock.Controller) warp.Sender
		tx            *txs.Tx
		expectedErr   error
	}

	tests := []test{
		{
			name: "mempool has transaction",
			mempool: func() *pmempool.Mempool {
				mempool, err := pmempool.New("", metric.NewRegistry())
				require.NoError(t, err)
				require.NoError(t, mempool.Add(&txs.Tx{Unsigned: newBaseTx(t)}))
				return mempool
			}(),
			appSenderFunc: func(ctrl *gomock.Controller) warp.Sender {
				return &testSender{}
			},
			tx:          &txs.Tx{Unsigned: newBaseTx(t)},
			expectedErr: mempool.ErrDuplicateTx,
		},
		{
			name: "transaction marked as dropped in mempool",
			mempool: func() *pmempool.Mempool {
				mempool, err := pmempool.New("", metric.NewRegistry())
				require.NoError(t, err)
				mempool.MarkDropped(ids.Empty, errTest)
				return mempool
			}(),
			appSenderFunc: func(ctrl *gomock.Controller) warp.Sender {
				// Shouldn't gossip the tx
				return &testSender{}
			},
			tx:          &txs.Tx{Unsigned: newBaseTx(t)},
			expectedErr: errTest,
		},
		{
			name: "tx dropped",
			mempool: func() *pmempool.Mempool {
				mempool, err := pmempool.New("", metric.NewRegistry())
				require.NoError(t, err)
				return mempool
			}(),
			txVerifier: testTxVerifier{err: errTest},
			appSenderFunc: func(ctrl *gomock.Controller) warp.Sender {
				// Shouldn't gossip the tx
				return &testSender{}
			},
			tx:          &txs.Tx{Unsigned: newBaseTx(t)},
			expectedErr: errTest,
		},
		{
			name: "tx too big",
			mempool: func() *pmempool.Mempool {
				mempool, err := pmempool.New("", metric.NewRegistry())
				require.NoError(t, err)
				return mempool
			}(),
			appSenderFunc: func(ctrl *gomock.Controller) warp.Sender {
				// Shouldn't gossip the tx
				return &testSender{}
			},
			tx: func() *txs.Tx {
				tx := &txs.Tx{Unsigned: newBaseTx(t)}
				bytes := make([]byte, mempool.MaxTxSize+1)
				tx.SetBytes(bytes)
				return tx
			}(),
			expectedErr: mempool.ErrTxTooLarge,
		},
		{
			name: "tx conflicts",
			mempool: func() *pmempool.Mempool {
				mempool, err := pmempool.New("", metric.NewRegistry())
				require.NoError(t, err)

				require.NoError(t, mempool.Add(newConflictTx(t, ids.Empty)))
				return mempool
			}(),
			appSenderFunc: func(ctrl *gomock.Controller) warp.Sender {
				// Shouldn't gossip the tx
				return &testSender{}
			},
			tx:          newConflictTx(t, ids.ID{1}),
			expectedErr: mempool.ErrConflictsWithOtherTx,
		},
		{
			name: "mempool full",
			mempool: func() *pmempool.Mempool {
				m, err := pmempool.New("", metric.NewRegistry())
				require.NoError(t, err)

				// Fill the mempool to capacity (64 MiB / 2 MiB per tx = 32 txs)
				for i := 0; i < 32; i++ {
					tx := &txs.Tx{Unsigned: newBaseTx(t)}
					bytes := make([]byte, mempool.MaxTxSize)
					tx.SetBytes(bytes)
					tx.TxID = ids.GenerateTestID()
					require.NoError(t, m.Add(tx))
				}

				return m
			}(),
			appSenderFunc: func(ctrl *gomock.Controller) warp.Sender {
				// Shouldn't gossip the tx
				return &testSender{}
			},
			tx: func() *txs.Tx {
				tx := &txs.Tx{Unsigned: newBaseTx(t)}
				tx.SetBytes([]byte{1, 2, 3})
				return tx
			}(),
			expectedErr: mempool.ErrMempoolFull,
		},
		{
			name: "happy path",
			mempool: func() *pmempool.Mempool {
				mempool, err := pmempool.New("", metric.NewRegistry())
				require.NoError(t, err)
				return mempool
			}(),
			appSenderFunc: func(ctrl *gomock.Controller) warp.Sender {
				// testSender tracks if SendGossip was called
				return &testSender{}
			},
			tx:          &txs.Tx{Unsigned: newBaseTx(t)},
			expectedErr: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require := require.New(t)
			ctrl := gomock.NewController(t)

			rt := consensustest.Runtime(t, ids.Empty)
			// Extract values directly from Runtime
			nodeID := rt.NodeID
			netID := rt.ChainID
			// Use a simple test logger for now
			logger := log.NoLog{}
			// Create a mock validator state that returns sensible defaults
			validatorState := &mockValidatorState{
				height: 100,
				validators: map[ids.NodeID]*validators.GetValidatorOutput{
					nodeID: {
						NodeID:    nodeID,
						PublicKey: nil,
						Weight:    100,
					},
				},
			}
			n, err := New(
				logger,
				nodeID,
				netID,
				validatorState,
				tt.txVerifier,
				tt.mempool,
				tt.appSenderFunc(ctrl),
				nil,
				nil,
				nil,
				metric.NewRegistry(),
				testConfig,
			)
			require.NoError(err)

			err = n.IssueTxFromRPC(tt.tx)
			require.ErrorIs(err, tt.expectedErr)

			require.NoError(n.txPushGossiper.Gossip(context.Background()))
		})
	}
}
