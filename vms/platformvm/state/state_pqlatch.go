// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package state

import (
	"github.com/luxfi/database"
)

// PQLatchKey holds the chain time, in Unix seconds, at which the sunset
// readiness guard first held ready at or after the sunset.
var PQLatchKey = []byte("pq sunset latch")

// PQLatch is the one-way record that the post-quantum sunset has taken effect.
// It is set once and never cleared.
type PQLatch interface {
	// GetPQLatch is the chain time (Unix seconds) the sunset latched, if it has.
	GetPQLatch() (uint64, bool)
	// PutPQLatch latches the sunset at the given chain time. Later calls keep
	// the first value.
	PutPQLatch(at uint64)
}

func (s *state) GetPQLatch() (uint64, bool) {
	if s.pqLatchPending {
		return s.pqLatchAt, true
	}
	v, err := database.GetUInt64(s.singletonDB, PQLatchKey)
	if err != nil {
		return 0, false
	}
	return v, true
}

func (s *state) PutPQLatch(at uint64) {
	if _, ok := s.GetPQLatch(); ok {
		return
	}
	s.pqLatchAt, s.pqLatchPending = at, true
}

func (s *state) writePQLatch() error {
	if !s.pqLatchPending {
		return nil
	}
	if err := database.PutUInt64(s.singletonDB, PQLatchKey, s.pqLatchAt); err != nil {
		return err
	}
	s.pqLatchPending = false
	return nil
}

func (d *diff) GetPQLatch() (uint64, bool) {
	if d.pqLatch != nil {
		return *d.pqLatch, true
	}
	parent, ok := d.stateVersions.GetState(d.parentID)
	if !ok {
		return 0, false
	}
	return parent.GetPQLatch()
}

func (d *diff) PutPQLatch(at uint64) {
	if _, ok := d.GetPQLatch(); ok {
		return
	}
	d.pqLatch = &at
}
