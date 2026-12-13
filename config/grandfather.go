// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package config

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/go-json-experiment/json"
	"github.com/spf13/viper"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/staking/binding"
)

// loadGrandfather returns the roster of staker bindings, or nil when none is
// configured. A content flag wins over a file, a file over the KMS secret.
// Every binding is verified for networkID. If this node's own ML-DSA key is
// bound, it is bound to the NodeID of the certificate this node holds, so a
// node cannot run under a binding made for another staker's certificate.
func loadGrandfather(v *viper.Viper, networkID uint32, kms kmsKeys, leaf *x509.Certificate, mldsaPub []byte) (*binding.Roster, error) {
	raw, err := readBindings(v, kms)
	if err != nil {
		return nil, err
	}
	want := v.GetString(StakingGrandfatherDigestKey)
	if len(raw) == 0 {
		if want != "" {
			return nil, fmt.Errorf("a roster digest is pinned but no staker bindings were supplied")
		}
		return nil, nil
	}
	var bs []binding.Binding
	if err := json.Unmarshal(raw, &bs); err != nil {
		return nil, fmt.Errorf("parsing staker bindings: %w", err)
	}
	roster, err := binding.NewRoster(networkID, bs)
	if err != nil {
		return nil, fmt.Errorf("staker bindings: %w", err)
	}
	// The roster decides who may propose, so every node must hold the same one:
	// it is never run unpinned.
	if want == "" {
		return nil, fmt.Errorf("staker bindings need %s: every validator must hold the same roster", StakingGrandfatherDigestKey)
	}
	{
		d := roster.Digest()
		if got := hex.EncodeToString(d[:]); !strings.EqualFold(got, want) {
			return nil, fmt.Errorf("staker bindings have digest %s, not the pinned %s", got, want)
		}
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
			return nil, fmt.Errorf("this node's ML-DSA key is bound to %s but no staking certificate is loaded", bound)
		}
		if own != bound {
			return nil, fmt.Errorf("this node's ML-DSA key is bound to %s but its staking certificate is %s", bound, own)
		}
		// The stake has moved to the key's own NodeID: keep the roster for the
		// peers still bound, and derive this node's NodeID from the key.
		if v.GetBool(StakingGrandfatherMigratedKey) {
			roster.Release(mldsaPub)
		}
	} else if v.GetBool(StakingGrandfatherMigratedKey) {
		return nil, fmt.Errorf("%s is set but this node's ML-DSA key is not bound in the roster", StakingGrandfatherMigratedKey)
	} else if _, ok := roster.Key(own); ok && leaf != nil {
		return nil, fmt.Errorf("this node holds the staking certificate of %s, whose bound ML-DSA key is not the one it loaded; a genesis staker does not run as a stranger", own)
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
