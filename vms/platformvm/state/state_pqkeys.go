// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/luxfi/database"
	"github.com/luxfi/ids"
)

// PQKeys is the registry of ML-DSA keys bound to staker NodeIDs. It is
// append-only: a NodeID's key and a key's NodeID are each set once.
type PQKeys interface {
	// GetPQKey is the key registered for nodeID in this chain state, pending
	// registrations included.
	GetPQKey(nodeID ids.NodeID) ([]byte, bool)
	// PQKeyNode is the NodeID a key is registered to in this chain state.
	PQKeyNode(key []byte) (ids.NodeID, bool)
	// PutPQKey registers key for nodeID.
	PutPQKey(nodeID ids.NodeID, key []byte)
}

func pqKeyHash(key []byte) []byte {
	h := sha256.Sum256(key)
	return h[:]
}

// A stored record is the registering block's height, then the key.
func encodePQKey(height uint64, key []byte) []byte {
	return append(binary.BigEndian.AppendUint64(nil, height), key...)
}

func (s *state) storedPQKey(nodeID ids.NodeID) (height uint64, key []byte, ok bool, err error) {
	v, err := s.pqKeysDB.Get(nodeID[:])
	if err == database.ErrNotFound {
		return 0, nil, false, nil
	}
	if err != nil {
		return 0, nil, false, err
	}
	if len(v) < 8 {
		return 0, nil, false, fmt.Errorf("pq key record for %s is %d bytes", nodeID, len(v))
	}
	return binary.BigEndian.Uint64(v), v[8:], true, nil
}

func (s *state) GetPQKey(nodeID ids.NodeID) ([]byte, bool) {
	if k, ok := s.addedPQKeys[nodeID]; ok {
		return k, true
	}
	_, k, ok, err := s.storedPQKey(nodeID)
	if err != nil || !ok {
		return nil, false
	}
	return k, true
}

// PQKeyAt is the key registered for nodeID by the block at height or before.
func (s *state) PQKeyAt(nodeID ids.NodeID, height uint64) ([]byte, bool) {
	h, k, ok, err := s.storedPQKey(nodeID)
	if err != nil || !ok || h > height {
		return nil, false
	}
	return k, true
}

func (s *state) PQKeyNode(key []byte) (ids.NodeID, bool) {
	for id, k := range s.addedPQKeys {
		if bytes.Equal(k, key) {
			return id, true
		}
	}
	v, err := s.pqKeyOwnersDB.Get(pqKeyHash(key))
	if err != nil {
		return ids.EmptyNodeID, false
	}
	id, err := ids.ToNodeID(v)
	return id, err == nil
}

func (s *state) PutPQKey(nodeID ids.NodeID, key []byte) {
	s.addedPQKeys[nodeID] = bytes.Clone(key)
}

func (s *state) writePQKeys(height uint64) error {
	for id, key := range s.addedPQKeys {
		if err := s.pqKeysDB.Put(id[:], encodePQKey(height, key)); err != nil {
			return err
		}
		if err := s.pqKeyOwnersDB.Put(pqKeyHash(key), id[:]); err != nil {
			return err
		}
		delete(s.addedPQKeys, id)
	}
	return nil
}

func (d *diff) GetPQKey(nodeID ids.NodeID) ([]byte, bool) {
	if k, ok := d.pqKeys[nodeID]; ok {
		return k, true
	}
	parent, ok := d.stateVersions.GetState(d.parentID)
	if !ok {
		return nil, false
	}
	return parent.GetPQKey(nodeID)
}

func (d *diff) PQKeyNode(key []byte) (ids.NodeID, bool) {
	for id, k := range d.pqKeys {
		if bytes.Equal(k, key) {
			return id, true
		}
	}
	parent, ok := d.stateVersions.GetState(d.parentID)
	if !ok {
		return ids.EmptyNodeID, false
	}
	return parent.PQKeyNode(key)
}

func (d *diff) PutPQKey(nodeID ids.NodeID, key []byte) {
	if d.pqKeys == nil {
		d.pqKeys = make(map[ids.NodeID][]byte)
	}
	d.pqKeys[nodeID] = bytes.Clone(key)
}
