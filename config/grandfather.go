// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package config

import (
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/go-json-experiment/json"
	"github.com/spf13/viper"

	"github.com/luxfi/ids"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/staking/binding"
)

// loadGrandfather returns the roster of staker bindings, or nil when none is
// configured. A content flag wins over a file, a file over the KMS secret.
// Every binding is verified for networkID. If this node's own ML-DSA key is
// bound, it is bound to the NodeID of the certificate this node holds, so a
// node cannot run under a binding made for another staker's certificate.
func loadGrandfather(v *viper.Viper, networkID uint32, kms *staking.KMSStakingKeys, leaf *x509.Certificate, mldsaPub []byte) (*binding.Roster, error) {
	raw, err := readBindings(v, kms)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	var bs []binding.Binding
	if err := json.Unmarshal(raw, &bs); err != nil {
		return nil, fmt.Errorf("parsing staker bindings: %w", err)
	}
	roster, err := binding.NewRoster(networkID, bs)
	if err != nil {
		return nil, fmt.Errorf("staker bindings: %w", err)
	}
	if bound, ok := roster.Bound(mldsaPub); ok {
		if leaf == nil {
			return nil, fmt.Errorf("this node's ML-DSA key is bound to %s but no staking certificate is loaded", bound)
		}
		own := ids.NodeIDFromCert(&ids.Certificate{Raw: leaf.Raw, PublicKey: leaf.PublicKey})
		if own != bound {
			return nil, fmt.Errorf("this node's ML-DSA key is bound to %s but its staking certificate is %s", bound, own)
		}
	}
	return roster, nil
}

func readBindings(v *viper.Viper, kms *staking.KMSStakingKeys) ([]byte, error) {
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
	if kms != nil && kms.PQBindings != "" {
		return []byte(kms.PQBindings), nil
	}
	return nil, nil
}
