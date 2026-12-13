// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package stakeable

import (
	"errors"
	"testing"

	"github.com/luxfi/mock/gomock"
	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/mldsafx"
	lux "github.com/luxfi/utxo"
	luxmock "github.com/luxfi/utxo/luxmock"
)

var errTest = errors.New("hi mom")

func TestLockOutVerify(t *testing.T) {
	tests := []struct {
		name             string
		locktime         uint64
		transferableOutF func(*gomock.Controller) lux.TransferableOut
		expectedErr      error
	}{
		{
			name:     "happy path",
			locktime: 1,
			transferableOutF: func(ctrl *gomock.Controller) lux.TransferableOut {
				o := luxmock.NewMockTransferableOut(ctrl)
				o.EXPECT().Verify().Return(nil)
				return o
			},
			expectedErr: nil,
		},
		{
			name:     "invalid locktime",
			locktime: 0,
			transferableOutF: func(*gomock.Controller) lux.TransferableOut {
				return nil
			},
			expectedErr: errInvalidLocktime,
		},
		{
			name:     "nested",
			locktime: 1,
			transferableOutF: func(*gomock.Controller) lux.TransferableOut {
				return &LockOut{}
			},
			expectedErr: errNestedStakeableLocks,
		},
		{
			name:     "inner output fails verification",
			locktime: 1,
			transferableOutF: func(ctrl *gomock.Controller) lux.TransferableOut {
				o := luxmock.NewMockTransferableOut(ctrl)
				o.EXPECT().Verify().Return(errTest)
				return o
			},
			expectedErr: errTest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)

			lockOut := &LockOut{
				Locktime:        tt.locktime,
				TransferableOut: tt.transferableOutF(ctrl),
			}
			require.Equal(t, tt.expectedErr, lockOut.Verify())
		})
	}
}

func TestLockInVerify(t *testing.T) {
	tests := []struct {
		name            string
		locktime        uint64
		transferableInF func(*gomock.Controller) lux.TransferableIn
		expectedErr     error
	}{
		{
			name:     "happy path",
			locktime: 1,
			transferableInF: func(ctrl *gomock.Controller) lux.TransferableIn {
				o := luxmock.NewMockTransferableIn(ctrl)
				o.EXPECT().Verify().Return(nil)
				return o
			},
			expectedErr: nil,
		},
		{
			name:     "invalid locktime",
			locktime: 0,
			transferableInF: func(*gomock.Controller) lux.TransferableIn {
				return nil
			},
			expectedErr: errInvalidLocktime,
		},
		{
			name:     "nested",
			locktime: 1,
			transferableInF: func(*gomock.Controller) lux.TransferableIn {
				return &LockIn{}
			},
			expectedErr: errNestedStakeableLocks,
		},
		{
			name:     "inner input fails verification",
			locktime: 1,
			transferableInF: func(ctrl *gomock.Controller) lux.TransferableIn {
				o := luxmock.NewMockTransferableIn(ctrl)
				o.EXPECT().Verify().Return(errTest)
				return o
			},
			expectedErr: errTest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)

			lockOut := &LockIn{
				Locktime:       tt.locktime,
				TransferableIn: tt.transferableInF(ctrl),
			}
			require.Equal(t, tt.expectedErr, lockOut.Verify())
		})
	}
}

// A stake-locked PQ output survives the state round trip.
func TestLockedPQOutputRoundTripsThroughState(t *testing.T) {
	key := make([]byte, mldsafx.MLDSA65PubKeyLen)
	key[0] = 7
	in := &lux.UTXO{
		UTXOID: lux.UTXOID{TxID: ids.GenerateTestID(), OutputIndex: 2},
		Asset:  lux.Asset{ID: ids.GenerateTestID()},
		Out: &LockOut{Locktime: 99, TransferableOut: &mldsafx.Out{TransferOutput: &mldsafx.TransferOutput{
			Amt: 5, OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Threshold: 1, Addrs: [][]byte{key}}}}},
	}
	b, err := in.WireBytes()
	require.NoError(t, err)
	got, err := lux.ParseUTXO(b)
	require.NoError(t, err)
	lo, ok := got.Out.(*LockOut)
	require.True(t, ok)
	require.Equal(t, uint64(99), lo.Locktime)
	pq, ok := mldsafx.Unwrap(lo.TransferableOut)
	require.True(t, ok)
	require.Equal(t, uint64(5), pq.Amt)
	require.Equal(t, [][]byte{key}, pq.Addrs)
}
