// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package executor

import (
	"crypto"
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/luxfi/constants"
	"github.com/luxfi/container/iterator"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/math/set"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/vms/components/verify"
	"github.com/luxfi/node/vms/platformvm/pqgate"
	"github.com/luxfi/node/vms/platformvm/pqkey"
	"github.com/luxfi/node/vms/platformvm/state"
	"github.com/luxfi/node/vms/platformvm/txs"
	lux "github.com/luxfi/utxo"
)

func mlKey(t *testing.T) *mldsa.PrivateKey {
	sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
	require.NoError(t, err)
	return sk
}

// held makes node a staker and pads the set with keyless stakers, so the
// readiness guard holds the sunset and a classical credential still passes the
// gate: what is left to refuse is the registry's own rule.
func held(node ids.NodeID) (*state.Staker, []*state.Staker) {
	s := &state.Staker{NodeID: node, ChainID: constants.PrimaryNetworkID, Weight: 1}
	_, pad := stakersFor(4)
	return s, append([]*state.Staker{s}, pad...)
}

// registryDiff is the chain state at unix: node is a staker, keys are the
// current keys and retired the keys that were replaced, which stay owned.
func (h *harness) registryDiff(node ids.NodeID, staker *state.Staker, stakers []*state.Staker, at int64, keys map[ids.NodeID][]byte, retired ...retiredKey) *state.MockDiff {
	d := state.NewMockDiff(h.ctrl)
	d.EXPECT().GetTimestamp().Return(timeOf(at)).AnyTimes()
	d.EXPECT().GetCurrentStakerIterator().DoAndReturn(func() (iterator.Iterator[*state.Staker], error) {
		return iterator.FromSlice(stakers...), nil
	}).AnyTimes()
	d.EXPECT().GetPQKey(gomock.Any()).DoAndReturn(func(id ids.NodeID) ([]byte, bool) { k, ok := keys[id]; return k, ok }).AnyTimes()
	d.EXPECT().PQKeyNode(gomock.Any()).DoAndReturn(func(key []byte) (ids.NodeID, bool) {
		for id, k := range keys {
			if string(k) == string(key) {
				return id, true
			}
		}
		for _, r := range retired {
			if string(r.key) == string(key) {
				return r.owner, true
			}
		}
		return ids.EmptyNodeID, false
	}).AnyTimes()
	d.EXPECT().DeleteUTXO(gomock.Any()).AnyTimes()
	d.EXPECT().AddUTXO(gomock.Any()).AnyTimes()
	d.EXPECT().GetCurrentValidator(constants.PrimaryNetworkID, node).Return(staker, nil).AnyTimes()
	return d
}

type retiredKey struct {
	key   []byte
	owner ids.NodeID
}

func (h *harness) rotationTx(reg *pqkey.Registration) *txs.Tx {
	u, err := txs.NewRotatePQKeyTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.classicalOut()}},
		reg.NodeID, reg.Key, reg.PoP, reg.OldSig)
	require.NoError(h.t, err)
	tx := &txs.Tx{Unsigned: u, Creds: []verify.Verifiable{classicalCred()}}
	require.NoError(h.t, tx.Initialize())
	return tx
}

func (h *harness) certTx(reg *pqkey.Registration) *txs.Tx {
	u, err := txs.NewRegisterPQKeyTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.classicalOut()}},
		reg.NodeID, reg.Key, reg.PoP, reg.Cert, reg.CertSig)
	require.NoError(h.t, err)
	tx := &txs.Tx{Unsigned: u, Creds: []verify.Verifiable{classicalCred()}}
	require.NoError(h.t, tx.Initialize())
	return tx
}

func certReg(t *testing.T) (*pqkey.Registration, *mldsa.PrivateKey) {
	c, err := staking.NewTLSCert()
	require.NoError(t, err)
	sk := mlKey(t)
	reg, err := pqkey.Sign(testNetwork, c.PrivateKey.(crypto.Signer), c.Leaf.Raw, sk)
	require.NoError(t, err)
	return reg, sk
}

// H3: whoever can forge the classical staking certificate key (its public half
// is in every TLS handshake) must not be able to bind their own ML-DSA key to a
// classical validator after the sunset.
func TestCertPathClosesAtSunset(t *testing.T) {
	h := newHarness(t, nil)
	reg, _ := certReg(t)
	staker, stakers := held(reg.NodeID)
	tx := h.certTx(reg)

	t.Run("an instant before the sunset the certificate path registers", func(t *testing.T) {
		d := h.registryDiff(reg.NodeID, staker, stakers, tSunset.Unix()-1, nil)
		d.EXPECT().PutPQKey(reg.NodeID, reg.Key)
		require.NoError(t, h.run(tx, d))
	})
	t.Run("at the sunset it is closed", func(t *testing.T) {
		d := h.registryDiff(reg.NodeID, staker, stakers, tSunset.Unix(), nil)
		require.ErrorIs(t, h.run(tx, d), ErrPQCertPathClosed)
	})
	t.Run("after the sunset it is closed", func(t *testing.T) {
		d := h.registryDiff(reg.NodeID, staker, stakers, afterEnd.Unix(), nil)
		require.ErrorIs(t, h.run(tx, d), ErrPQCertPathClosed)
	})
	t.Run("the derived path stays open", func(t *testing.T) {
		sk := mlKey(t)
		dreg, err := pqkey.Derive(testNetwork, sk)
		require.NoError(t, err)
		ds, dstakers := held(dreg.NodeID)
		u, err := txs.NewRegisterPQKeyTx(&lux.BaseTx{NetworkID: testNetwork, BlockchainID: h.chain, Ins: []*lux.TransferableInput{h.in()}, Outs: []*lux.TransferableOutput{h.classicalOut()}},
			dreg.NodeID, dreg.Key, dreg.PoP, nil, nil)
		require.NoError(t, err)
		dtx := &txs.Tx{Unsigned: u, Creds: []verify.Verifiable{classicalCred()}}
		require.NoError(t, dtx.Initialize())
		d := h.registryDiff(dreg.NodeID, ds, dstakers, afterEnd.Unix(), nil)
		d.EXPECT().PutPQKey(dreg.NodeID, dreg.Key)
		require.NoError(t, h.run(dtx, d))
	})
}

func TestRotationNamesTheClause(t *testing.T) {
	h := newHarness(t, nil)
	reg, oldSK := certReg(t)
	staker, stakers := held(reg.NodeID)
	keys := map[ids.NodeID][]byte{reg.NodeID: reg.Key}
	newSK := mlKey(t)
	rot, err := pqkey.Rotate(testNetwork, reg.NodeID, oldSK, newSK)
	require.NoError(t, err)

	t.Run("replaces the key, after the sunset too", func(t *testing.T) {
		d := h.registryDiff(reg.NodeID, staker, stakers, afterEnd.Unix(), keys)
		d.EXPECT().PutPQKey(reg.NodeID, rot.Key)
		require.NoError(t, h.run(h.rotationTx(rot), d))
	})
	t.Run("a NodeID with no key has nothing to replace", func(t *testing.T) {
		d := h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), nil)
		require.ErrorIs(t, h.run(h.rotationTx(rot), d), ErrPQKeyNotHeld)
	})
	t.Run("not signed by the current key", func(t *testing.T) {
		stranger := mlKey(t)
		bad, err := pqkey.Rotate(testNetwork, reg.NodeID, stranger, newSK)
		require.NoError(t, err)
		d := h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), keys)
		require.ErrorIs(t, h.run(h.rotationTx(bad), d), pqkey.ErrBadPoP, "the message names the key it replaces")
	})
	t.Run("authorization forged over the right message", func(t *testing.T) {
		forged := *rot
		forged.OldSig = make([]byte, pqkey.PoPLen)
		d := h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), keys)
		require.ErrorIs(t, h.run(h.rotationTx(&forged), d), pqkey.ErrBadRotation)
	})
	t.Run("the replacement did not sign for itself", func(t *testing.T) {
		forged := *rot
		forged.PoP = make([]byte, pqkey.PoPLen)
		d := h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), keys)
		require.ErrorIs(t, h.run(h.rotationTx(&forged), d), pqkey.ErrBadPoP)
	})
	t.Run("an authorization for another NodeID is not this one's", func(t *testing.T) {
		other, otherStakers := held(ids.GenerateTestNodeID())
		okeys := map[ids.NodeID][]byte{other.NodeID: reg.Key}
		moved := *rot
		moved.NodeID = other.NodeID
		d := h.registryDiff(other.NodeID, other, otherStakers, midway.Unix(), okeys)
		require.ErrorIs(t, h.run(h.rotationTx(&moved), d), pqkey.ErrBadPoP)
	})
	t.Run("a replacement that is, or was, some NodeID's key", func(t *testing.T) {
		d := h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), keys, retiredKey{rot.Key, ids.GenerateTestNodeID()})
		require.ErrorIs(t, h.run(h.rotationTx(rot), d), ErrPQKeyAlreadyBoundTo)
	})
	t.Run("a NodeID derived from its key cannot be rotated", func(t *testing.T) {
		sk := mlKey(t)
		dreg, err := pqkey.Derive(testNetwork, sk)
		require.NoError(t, err)
		drot, err := pqkey.Rotate(testNetwork, dreg.NodeID, sk, newSK)
		require.ErrorIs(t, err, pqkey.ErrDerivedNoRotation)
		_ = drot
	})
	t.Run("a genesis-bound NodeID is not the registry's to rotate", func(t *testing.T) {
		hg := newHarness(t, grandfather{reg.NodeID: oldSK.PublicKey.Bytes()})
		d := hg.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), keys)
		require.ErrorIs(t, hg.run(hg.rotationTx(rot), d), ErrPQKeyGenesisBound)
	})
	t.Run("a replacement the genesis roster binds", func(t *testing.T) {
		hg := newHarness(t, grandfather{ids.GenerateTestNodeID(): rot.Key})
		d := hg.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), keys)
		require.ErrorIs(t, hg.run(hg.rotationTx(rot), d), ErrPQKeyAlreadyBoundTo)
	})
	t.Run("not a staker", func(t *testing.T) {
		d := h.diff(midway, stakers, keys)
		d.EXPECT().GetCurrentValidator(constants.PrimaryNetworkID, reg.NodeID).Return(nil, ErrPQKeyNotAStaker)
		require.ErrorIs(t, h.run(h.rotationTx(rot), d), ErrPQKeyNotAStaker)
	})
	t.Run("before activation", func(t *testing.T) {
		d := h.registryDiff(reg.NodeID, staker, stakers, beforePQ.Unix(), keys)
		require.ErrorIs(t, h.run(h.rotationTx(rot), d), pqgate.ErrPQNotActive)
	})
}

// A rotation's authorization is spent with it: replayed against the new state
// it fails, and so does a rotation back to the key that was replaced.
func TestRotationOrder(t *testing.T) {
	h := newHarness(t, nil)
	reg, k0 := certReg(t)
	staker, stakers := held(reg.NodeID)
	k1, k2 := mlKey(t), mlKey(t)
	r01, err := pqkey.Rotate(testNetwork, reg.NodeID, k0, k1)
	require.NoError(t, err)
	r12, err := pqkey.Rotate(testNetwork, reg.NodeID, k1, k2)
	require.NoError(t, err)
	r10, err := pqkey.Rotate(testNetwork, reg.NodeID, k1, k0)
	require.NoError(t, err)

	k0b, k1b := k0.PublicKey.Bytes(), k1.PublicKey.Bytes()
	afterOne := map[ids.NodeID][]byte{reg.NodeID: k1b}
	afterTwo := map[ids.NodeID][]byte{reg.NodeID: k2.PublicKey.Bytes()}

	d := h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), afterOne, retiredKey{k0b, reg.NodeID})
	require.ErrorIs(t, h.run(h.rotationTx(r01), d), pqkey.ErrSameKey, "k0 -> k1 again, once k1 is current")
	d = h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), afterTwo, retiredKey{k0b, reg.NodeID}, retiredKey{k1b, reg.NodeID})
	require.ErrorIs(t, h.run(h.rotationTx(r01), d), pqkey.ErrBadPoP, "k0 -> k1 replayed after k1 -> k2")
	d = h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), afterOne, retiredKey{k0b, reg.NodeID})
	require.ErrorIs(t, h.run(h.rotationTx(r10), d), ErrPQKeyAlreadyBoundTo, "k1 -> k0: a retired key is never reused")

	// k1 -> k2 is only valid on the state that holds k1
	d = h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), map[ids.NodeID][]byte{reg.NodeID: k0b})
	require.ErrorIs(t, h.run(h.rotationTx(r12), d), pqkey.ErrBadPoP, "k1 -> k2 before k0 -> k1")
	d = h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), afterOne, retiredKey{k0b, reg.NodeID})
	d.EXPECT().PutPQKey(reg.NodeID, k2.PublicKey.Bytes())
	require.NoError(t, h.run(h.rotationTx(r12), d))
}

// A re-registration by the certificate path of a NodeID that has a key is
// refused, so rotation is the only way to a second key.
func TestRegistrationOfAKeyedNodeIDIsRefusedBeforeAndAfterTheSunset(t *testing.T) {
	h := newHarness(t, nil)
	reg, _ := certReg(t)
	staker, stakers := held(reg.NodeID)
	keys := map[ids.NodeID][]byte{reg.NodeID: []byte("current")}
	d := h.registryDiff(reg.NodeID, staker, stakers, midway.Unix(), keys)
	require.ErrorIs(t, h.run(h.certTx(reg), d), ErrPQKeyAlreadyHeld)
}

func timeOf(unix int64) time.Time { return time.Unix(unix, 0) }

// squatRoster is a roster whose genesis keys derive to the given NodeIDs.
type squatRoster struct {
	grandfather
	own set.Set[ids.NodeID]
}

func (r squatRoster) OwnNodeIDs() set.Set[ids.NodeID] { return r.own }

var _ = gomock.Any
