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

// PQKeys is the registry of ML-DSA keys bound to staker NodeIDs. A key is bound
// to one NodeID for good, even after it is replaced: a NodeID's current key is
// its latest, and a key that was ever registered can never be registered again.
type PQKeys interface {
	// GetPQKey is the current key registered for nodeID in this chain state,
	// pending registrations included.
	GetPQKey(nodeID ids.NodeID) ([]byte, bool)
	// PQKeyNode is the NodeID a key is, or ever was, registered to in this
	// chain state.
	PQKeyNode(key []byte) (ids.NodeID, bool)
	// PutPQKey makes key the current key of nodeID; the previous one stops
	// speaking for it in this block.
	PutPQKey(nodeID ids.NodeID, key []byte)
}

func pqKeyHash(key []byte) []byte {
	h := sha256.Sum256(key)
	return h[:]
}

// A stored record is a NodeID's key history, oldest first: for each key the
// registering block's height (8B), the key length (4B), then the key.
type pqKeyRecord struct {
	height uint64
	key    []byte
}

func encodePQKeys(rs []pqKeyRecord) []byte {
	var out []byte
	for _, r := range rs {
		out = binary.BigEndian.AppendUint64(out, r.height)
		out = binary.BigEndian.AppendUint32(out, uint32(len(r.key)))
		out = append(out, r.key...)
	}
	return out
}

func decodePQKeys(v []byte) ([]pqKeyRecord, error) {
	var rs []pqKeyRecord
	for len(v) > 0 {
		if len(v) < 12 {
			return nil, fmt.Errorf("pq key record truncated: %d bytes", len(v))
		}
		n := int(binary.BigEndian.Uint32(v[8:12]))
		if len(v) < 12+n {
			return nil, fmt.Errorf("pq key record truncated: key of %d bytes in %d", n, len(v)-12)
		}
		rs = append(rs, pqKeyRecord{height: binary.BigEndian.Uint64(v), key: v[12 : 12+n]})
		v = v[12+n:]
	}
	return rs, nil
}

func (s *state) storedPQKeys(nodeID ids.NodeID) ([]pqKeyRecord, error) {
	v, err := s.pqKeysDB.Get(nodeID[:])
	if err == database.ErrNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rs, err := decodePQKeys(v)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", nodeID, err)
	}
	return rs, nil
}

func (s *state) GetPQKey(nodeID ids.NodeID) ([]byte, bool) {
	if ks := s.addedPQKeys[nodeID]; len(ks) > 0 {
		return ks[len(ks)-1], true
	}
	rs, err := s.storedPQKeys(nodeID)
	if err != nil || len(rs) == 0 {
		return nil, false
	}
	return rs[len(rs)-1].key, true
}

// PQKeyAt is the key that spoke for nodeID after the block at height: the
// latest registered by that block. A key replaced by a block at or below
// height is gone at height.
func (s *state) PQKeyAt(nodeID ids.NodeID, height uint64) ([]byte, bool) {
	rs, err := s.storedPQKeys(nodeID)
	if err != nil {
		return nil, false
	}
	for i := len(rs) - 1; i >= 0; i-- {
		if rs[i].height <= height {
			return rs[i].key, true
		}
	}
	return nil, false
}

func (s *state) PQKeyNode(key []byte) (ids.NodeID, bool) {
	for id, ks := range s.addedPQKeys {
		for _, k := range ks {
			if bytes.Equal(k, key) {
				return id, true
			}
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
	s.addedPQKeys[nodeID] = append(s.addedPQKeys[nodeID], bytes.Clone(key))
}

func (s *state) writePQKeys(height uint64) error {
	for id, keys := range s.addedPQKeys {
		rs, err := s.storedPQKeys(id)
		if err != nil {
			return err
		}
		for _, key := range keys {
			rs = append(rs, pqKeyRecord{height: height, key: key})
			if err := s.pqKeyOwnersDB.Put(pqKeyHash(key), id[:]); err != nil {
				return err
			}
		}
		if err := s.pqKeysDB.Put(id[:], encodePQKeys(rs)); err != nil {
			return err
		}
		delete(s.addedPQKeys, id)
	}
	return nil
}

func (d *diff) GetPQKey(nodeID ids.NodeID) ([]byte, bool) {
	if ks := d.pqKeys[nodeID]; len(ks) > 0 {
		return ks[len(ks)-1], true
	}
	parent, ok := d.stateVersions.GetState(d.parentID)
	if !ok {
		return nil, false
	}
	return parent.GetPQKey(nodeID)
}

func (d *diff) PQKeyNode(key []byte) (ids.NodeID, bool) {
	for id, ks := range d.pqKeys {
		for _, k := range ks {
			if bytes.Equal(k, key) {
				return id, true
			}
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
		d.pqKeys = make(map[ids.NodeID][][]byte)
	}
	d.pqKeys[nodeID] = append(d.pqKeys[nodeID], bytes.Clone(key))
}
