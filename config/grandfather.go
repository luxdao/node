// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package config

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/go-json-experiment/json"
	"github.com/spf13/viper"

	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/node/config/node"
	"github.com/luxfi/node/staking/binding"
)

// Named refusals of strict-profile grandfathering; callers match with errors.Is.
var (
	errBindingsMalformed = errors.New("staker bindings are malformed")
	errPinNoBindings     = errors.New("a roster digest is pinned but no staker bindings were supplied")
	errBindingsUnpinned  = fmt.Errorf("staker bindings need %s: every validator must hold the same roster", StakingGrandfatherDigestKey)
	errPinMismatch       = errors.New("staker bindings do not match the pinned roster digest")
	errOwnKeyBinding     = errors.New("this node's ML-DSA key and staking certificate are not a pair the roster knows")
)

// parseGrandfather returns the roster of staker bindings, or nil when none is
// configured. A content flag wins over a file, a file over the KMS secret.
// Every binding is verified for networkID, whatever the profile: the field is
// operator-supplied, and a malformed one is better refused at deploy than found
// when the network turns strict. Parsing enforces nothing; see enforceGrandfather.
func parseGrandfather(v *viper.Viper, networkID uint32, kms kmsKeys) (*binding.Roster, error) {
	raw, err := readBindings(v, kms)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var bs []binding.Binding
	if err := json.Unmarshal(raw, &bs); err != nil {
		return nil, fmt.Errorf("%w: parsing: %w", errBindingsMalformed, err)
	}
	roster, err := binding.NewRoster(networkID, bs)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errBindingsMalformed, err)
	}
	return roster, nil
}

// settleStaking applies the network's profile to the staking identity, once.
// Strict: bindings are enforced and the ML-DSA key is the node's identity.
// Classical-compat: the roster AND the ML-DSA key are dropped, so the node has
// exactly one identity, its certificate's, for NodeID derivation, the peer
// handshake and block signing alike. A key that stayed would sign proposals
// under an ML-DSA-derived NodeID the validator set has never heard of.
func settleStaking(v *viper.Viper, sc *node.StakingConfig, strict bool, genesis [32]byte) error {
	roster, err := enforceGrandfather(v, sc.Grandfather, strict, genesis, sc.StakingTLSCert.Leaf, sc.StakingMLDSAPub)
	if err != nil {
		return err
	}
	sc.Grandfather = roster
	if !strict {
		sc.StakingMLDSA, sc.StakingMLDSAPub = nil, nil
	}
	return nil
}

// enforceGrandfather is the one place the profile decides what bindings mean.
//
// A network whose profile does not use ML-DSA identities (classical-compat)
// takes no part in grandfathering: the parsed roster, and any digest pin, are
// inert and dropped, so a nil roster flows to every consumer and binds nothing.
// A strict profile keeps the whole contract: the roster must be pinned, must
// hash to the pin, must hold this node's own (key, certificate) pair, and is
// pinned to this node's genesis.
func enforceGrandfather(v *viper.Viper, roster *binding.Roster, strict bool, genesis [32]byte, leaf *x509.Certificate, mldsaPub []byte) (*binding.Roster, error) {
	want := v.GetString(StakingGrandfatherDigestKey)
	if !strict {
		switch {
		case roster.Len() > 0 && want != "":
			log.Warn("classical-compat network: staker bindings and roster digest pin are ignored until the profile turns strict",
				"bindings", roster.Len())
		case roster.Len() > 0:
			log.Info("classical-compat network: staker bindings are inert until the profile turns strict",
				"bindings", roster.Len())
		case want != "":
			log.Warn("classical-compat network: roster digest pin is ignored until the profile turns strict")
		}
		return nil, nil
	}
	if roster == nil {
		if want != "" {
			return nil, errPinNoBindings
		}
		return nil, nil
	}
	// The roster decides who may propose, so every node must hold the same one:
	// it is never run unpinned.
	if want == "" {
		return nil, errBindingsUnpinned
	}
	d := roster.Digest()
	if got := hex.EncodeToString(d[:]); !strings.EqualFold(got, want) {
		return nil, fmt.Errorf("%w: have %s, pinned %s", errPinMismatch, got, want)
	}
	// The key this node runs and the certificate it holds must be a pair the
	// roster knows, whichever way it is looked up. A genesis staker that comes
	// up with some other ML-DSA key is not a grandfathered node but a stranger
	// that no peer will talk to, and it must not start as one.
	var own ids.NodeID
	if leaf != nil {
		own = ids.NodeIDFromCert(&ids.Certificate{Raw: leaf.Raw, PublicKey: leaf.PublicKey})
	}
	if bound, ok := roster.Bound(mldsaPub); ok {
		if leaf == nil {
			return nil, fmt.Errorf("%w: key is bound to %s but no staking certificate is loaded", errOwnKeyBinding, bound)
		}
		if own != bound {
			return nil, fmt.Errorf("%w: key is bound to %s but the certificate is %s", errOwnKeyBinding, bound, own)
		}
	} else if _, ok := roster.Key(own); ok && leaf != nil {
		return nil, fmt.Errorf("%w: this node holds the certificate of %s, whose bound ML-DSA key is not the one it loaded; a genesis staker does not run as a stranger", errOwnKeyBinding, own)
	}
	// The bindings commit to this genesis; a roster for any other refuses the node.
	if err := roster.Pin(genesis); err != nil {
		return nil, fmt.Errorf("staker bindings do not belong to this genesis: %w", err)
	}
	return roster, nil
}

func readBindings(v *viper.Viper, kms kmsKeys) ([]byte, error) {
	if raw := v.GetString(StakingGrandfatherContentKey); raw != "" {
		b, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return nil, fmt.Errorf("decode %s base64: %w", StakingGrandfatherContentKey, err)
		}
		return b, nil
	}
	if path := getExpandedArg(v, StakingGrandfatherFileKey); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", StakingGrandfatherFileKey, err)
		}
		return b, nil
	}
	if kms != nil {
		held, err := kms()
		if err != nil {
			return nil, fmt.Errorf("fetching staking keys from KMS: %w", err)
		}
		return []byte(held.PQBindings), nil
	}
	return nil, nil
}
