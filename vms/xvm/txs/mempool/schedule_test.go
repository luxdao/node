// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package mempool

import (
	"errors"
	"testing"
	"time"

	"github.com/luxfi/node/upgrade"
	"github.com/luxfi/node/vms/platformvm/pqgate"
	"github.com/luxfi/node/vms/xvm/fxs"
	"github.com/luxfi/node/vms/xvm/txs"
	"github.com/luxfi/utxo/secp256k1fx"
)

var (
	t0     = time.Unix(1_800_000_000, 0)
	sunset = upgrade.PQSchedule{Activation: t0, Sunset: t0.Add(time.Hour)}
)

func classicalTx() *txs.Tx {
	tx := newTx(0, 32)
	tx.Creds = []*fxs.FxCredential{{Credential: &secp256k1fx.Credential{}}}
	return tx
}

func mempoolAt(t *testing.T, s upgrade.PQSchedule, now time.Time) *Mempool {
	m, err := newMempool()
	if err != nil {
		t.Fatalf("newMempool: %v", err)
	}
	m.SetSchedule(s)
	m.now = func() time.Time { return now }
	return m
}

// After the sunset a classical credential is refused on X unless the tx exits.
func TestXMempoolRefusesClassicalAfterSunset(t *testing.T) {
	m := mempoolAt(t, sunset, sunset.Sunset)
	if err := m.Add(classicalTx()); !errors.Is(err, pqgate.ErrClassicalSunset) {
		t.Fatalf("got %v, want ErrClassicalSunset", err)
	}
}

func TestXMempoolAdmitsClassicalBeforeSunset(t *testing.T) {
	m := mempoolAt(t, sunset, sunset.Sunset.Add(-time.Nanosecond))
	if err := m.Add(classicalTx()); err != nil {
		t.Fatalf("got %v, want admission", err)
	}
}

// With no schedule (a chain that is not strict) nothing is refused.
func TestXMempoolWithoutScheduleAdmitsClassical(t *testing.T) {
	m := mempoolAt(t, upgrade.PQSchedule{}, sunset.Sunset.Add(time.Hour))
	if err := m.Add(classicalTx()); err != nil {
		t.Fatalf("got %v, want admission", err)
	}
}

// An export is the exit door: it carries classical credentials after the sunset.
func TestXMempoolAdmitsClassicalExportAfterSunset(t *testing.T) {
	m := mempoolAt(t, sunset, sunset.Sunset.Add(time.Hour))
	tx := classicalTx()
	tx.Unsigned = &txs.ExportTx{}
	if err := m.Add(tx); err != nil {
		t.Fatalf("got %v, want admission", err)
	}
}
