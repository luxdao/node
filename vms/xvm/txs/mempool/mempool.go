// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package mempool

import (
	"sync"
	"time"

	"github.com/luxfi/metric"
	"github.com/luxfi/node/upgrade"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/platformvm/pqgate"
	txmempool "github.com/luxfi/node/vms/txs/mempool"
	"github.com/luxfi/node/vms/xvm/txs"
)

type Mempool struct {
	txmempool.Mempool[*txs.Tx]

	// schedMu guards the schedule. The zero schedule never sunsets.
	schedMu  sync.RWMutex
	schedule upgrade.PQSchedule
	now      func() time.Time
}

func New(namespace string, registerer metric.Registerer) (*Mempool, error) {
	metrics, err := txmempool.NewMetrics(namespace, registerer)
	if err != nil {
		return nil, err
	}
	pool := txmempool.New[*txs.Tx](
		metrics,
	)
	return &Mempool{Mempool: pool, now: time.Now}, nil
}

// SetSchedule installs the chain's post-quantum schedule (pqgate.ScheduleFor).
func (m *Mempool) SetSchedule(s upgrade.PQSchedule) {
	m.schedMu.Lock()
	m.schedule = s
	m.schedMu.Unlock()
}

func (m *Mempool) Add(tx *txs.Tx) error {
	m.schedMu.RLock()
	s := m.schedule
	m.schedMu.RUnlock()
	// X wraps each credential in fxs.FxCredential; the gate reads the inner one.
	creds := make([]verify.Verifiable, len(tx.Creds))
	for i, c := range tx.Creds {
		if c != nil {
			creds[i] = c.Credential
		}
	}
	_, exits := tx.Unsigned.(*txs.ExportTx)
	if err := pqgate.AdmitExit(s, m.now(), creds, exits); err != nil {
		return err
	}
	return m.Mempool.Add(tx)
}

func (m *Mempool) HasTxs() bool {
	return m.Len() > 0
}
