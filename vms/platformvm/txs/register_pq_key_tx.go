// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package txs

import (
	"errors"
	"fmt"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/vms/mldsafx"
	"github.com/luxfi/runtime"
	lux "github.com/luxfi/utxo"
	"github.com/luxfi/zap"
)

var (
	_ UnsignedTx = (*RegisterPQKeyTx)(nil)

	ErrBadPQKeyLength     = errors.New("pq key must be an ML-DSA-65 public key")
	ErrBadPQPoPLength     = errors.New("pq proof of possession must be an ML-DSA-65 signature")
	ErrPartialCertificate = errors.New("pq key registration: certificate and its signature are both set or both empty")
)

// RegisterPQKeyTx binds an ML-DSA-65 key to a staker NodeID. It is a spending
// tx (the envelope pays the fee); the delta fields are the key, its proof of
// possession, and either the staking certificate with its key's signature or,
// for a NodeID derived from the key, neither; pqkey.Registration checks which.
//
// Wire: zap header + object{ envelope@0..76, NodeID:20B@77, Key:ptr@97,
// PoP:ptr@105, Cert:ptr@113, CertSig:ptr@121 } (kind=kindRegisterPQKey).
type RegisterPQKeyTx struct {
	spendingTx
}

const (
	offRegNodeID  = spendSize // 20B
	offRegKey     = 97
	offRegPoP     = 105
	offRegCert    = 113
	offRegCertSig = 121
	sizeRegister  = 129
)

// NewRegisterPQKeyTx builds the tx into a fresh zap buffer.
func NewRegisterPQKeyTx(base *lux.BaseTx, nodeID ids.NodeID, key, pop, cert, certSig []byte) (*RegisterPQKeyTx, error) {
	b := zap.NewBuilder(zap.HeaderSize + 512 + sizeRegister + len(key) + len(pop) + len(cert) + len(certSig))
	p, err := writeSpending(b, base)
	if err != nil {
		return nil, err
	}
	ob := b.StartObject(sizeRegister)
	setEnvelope(ob, kindRegisterPQKey, base, p)
	ob.SetBytesFixed(offRegNodeID, nodeID[:])
	ob.SetBytes(offRegKey, key)
	ob.SetBytes(offRegPoP, pop)
	ob.SetBytes(offRegCert, cert)
	ob.SetBytes(offRegCertSig, certSig)
	ob.FinishAsRoot()
	msg, err := zap.Parse(b.Finish())
	if err != nil {
		return nil, err
	}
	return &RegisterPQKeyTx{spendingTx{msg}}, nil
}

func (tx *RegisterPQKeyTx) NodeID() ids.NodeID {
	var id ids.NodeID
	copy(id[:], tx.root().BytesFixedSlice(offRegNodeID, ids.NodeIDLen))
	return id
}

func (tx *RegisterPQKeyTx) bytesAt(off int) []byte {
	return append([]byte(nil), tx.root().Bytes(off)...)
}

// Key is the ML-DSA-65 public key being registered.
func (tx *RegisterPQKeyTx) Key() []byte { return tx.bytesAt(offRegKey) }

// PoP is the key's signature over the registration.
func (tx *RegisterPQKeyTx) PoP() []byte { return tx.bytesAt(offRegPoP) }

// Cert is the DER staking certificate whose hash is the NodeID.
func (tx *RegisterPQKeyTx) Cert() []byte { return tx.bytesAt(offRegCert) }

// CertSig is the certificate key's signature over the registration.
func (tx *RegisterPQKeyTx) CertSig() []byte { return tx.bytesAt(offRegCertSig) }

func (tx *RegisterPQKeyTx) SyntacticVerify(rt *runtime.Runtime) error {
	switch {
	case tx == nil:
		return ErrNilTx
	case len(tx.root().Bytes(offRegKey)) != mldsafx.MLDSA65PubKeyLen:
		return fmt.Errorf("%w: %d bytes", ErrBadPQKeyLength, len(tx.root().Bytes(offRegKey)))
	case len(tx.root().Bytes(offRegPoP)) != mldsafx.MLDSA65SigLen:
		return fmt.Errorf("%w: %d bytes", ErrBadPQPoPLength, len(tx.root().Bytes(offRegPoP)))
	case (len(tx.root().Bytes(offRegCert)) == 0) != (len(tx.root().Bytes(offRegCertSig)) == 0):
		return ErrPartialCertificate
	}
	return verifyBaseTx(tx.baseTx(), rt)
}

func (tx *RegisterPQKeyTx) Visit(visitor Visitor) error {
	return visitor.RegisterPQKeyTx(tx)
}
