package stakeable

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/mldsafx"
	lux "github.com/luxfi/utxo"
)

func TestPQUTXORoundTripsThroughState(t *testing.T) {
	key := make([]byte, mldsafx.MLDSA65PubKeyLen)
	in := &lux.UTXO{UTXOID: lux.UTXOID{TxID: ids.GenerateTestID()}, Asset: lux.Asset{ID: ids.GenerateTestID()},
		Out: &mldsafx.Out{TransferOutput: &mldsafx.TransferOutput{Amt: 5, OutputOwners: mldsafx.OutputOwners{Level: mldsafx.SecLevelMLDSA65, Threshold: 1, Addrs: [][]byte{key}}}}}
	b, err := in.WireBytes()
	require.NoError(t, err)
	_, err = lux.ParseUTXO(b)
	require.NoError(t, err)
}
