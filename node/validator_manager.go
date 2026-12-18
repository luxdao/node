// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package node

import (
	"context"
	"sync"
	"sync/atomic"

	"lux.network/consensus/networking/handler"
	"lux.network/constants"
	"lux.network/ids"
	"lux.network/log"
	"lux.network/node/message"
	"lux.network/node/version"
	"lux.network/timer"
	validators "lux.network/validators"
)

var _ Router = (*ValidatorManager)(nil)

// ValidatorManager wraps the consensus router and handles:
// - Validator connection tracking
// - Beacon connection management for bootstrap
// - Sybil protection weight management
type ValidatorManager struct {
	Router
	log log.Logger

	// Validator tracking
	vdrs       validators.Manager
	validators map[ids.ID]map[ids.NodeID]uint64
	weight     uint64
	mu         sync.RWMutex

	// Tracked chain IDs - validators are added to these on connect
	// when sybil protection is disabled
	trackedNetworks []ids.ID

	// Beacon tracking for bootstrap
	beacons                     validators.Manager
	requiredConns               int64
	numConns                    int64
	onSufficientlyConnected     chan struct{}
	onceOnSufficientlyConnected sync.Once

	// Feature flags
	sybilProtectionDisabled bool
}

// ValidatorManagerConfig configures the validator manager
type ValidatorManagerConfig struct {
	Router                  Router
	Log                     log.Logger
	Validators              validators.Manager
	Beacons                 validators.Manager
	TrackedNetworks         []ids.ID
	SybilProtectionDisabled bool
	SybilProtectionWeight   uint64
	RequiredBeaconConns     int64
	OnSufficientlyConnected chan struct{}
}

// NewValidatorManager creates a new validator manager
func NewValidatorManager(cfg ValidatorManagerConfig) *ValidatorManager {
	return &ValidatorManager{
		Router:                  cfg.Router,
		log:                     cfg.Log,
		vdrs:                    cfg.Validators,
		validators:              make(map[ids.ID]map[ids.NodeID]uint64),
		weight:                  cfg.SybilProtectionWeight,
		trackedNetworks:         cfg.TrackedNetworks,
		beacons:                 cfg.Beacons,
		requiredConns:           cfg.RequiredBeaconConns,
		onSufficientlyConnected: cfg.OnSufficientlyConnected,
		sybilProtectionDisabled: cfg.SybilProtectionDisabled,
	}
}

func (v *ValidatorManager) Connected(nodeID ids.NodeID, nodeVersion *version.Application, netID ids.ID) {
	// When sybil protection is disabled, add connecting peers as validators
	// so they can participate in consensus voting
	if v.sybilProtectionDisabled && constants.PrimaryNetworkID == netID {
		// Add to the actual validator manager so network layer can find them
		// Generate a dummy txID from the nodeID (same pattern as node.go line 585-586)
		dummyTxID := ids.Empty
		copy(dummyTxID[:], nodeID.Bytes())

		// Add to primary network
		err := v.vdrs.AddStaker(
			constants.PrimaryNetworkID,
			nodeID,
			nil, // No BLS public key for dynamically discovered validators
			dummyTxID,
			v.weight,
		)
		if err != nil {
			v.log.Warn("failed to add validator on connect",
				log.Stringer("nodeID", nodeID),
				log.Reflect("error", err),
			)
		} else {
			v.log.Info("added validator on connect (sybil protection disabled)",
				log.Stringer("nodeID", nodeID),
				log.Stringer("netID", netID),
				log.Uint64("weight", v.weight),
			)
		}

		// Also add to ALL tracked network validator sets so each
		// network's consensus engine can find validators for the chains
		// it hosts. Without this, non-primary networks can't gossip
		// blocks because the validator set is empty. Under the
		// canonical model, validators validate networks; chains live on
		// networks.
		for _, networkID := range v.trackedNetworks {
			networkTxID := ids.Empty
			copy(networkTxID[:], nodeID.Bytes())
			if err := v.vdrs.AddStaker(networkID, nodeID, nil, networkTxID, v.weight); err != nil {
				v.log.Debug("failed to add network validator on connect",
					log.Stringer("nodeID", nodeID),
					log.Stringer("networkID", networkID),
					log.Reflect("error", err),
				)
			} else {
				v.log.Info("added network validator on connect (sybil protection disabled)",
					log.Stringer("nodeID", nodeID),
					log.Stringer("networkID", networkID),
				)
			}
		}

		// Also track locally for our records
		v.mu.Lock()
		if v.validators[netID] == nil {
			v.validators[netID] = make(map[ids.NodeID]uint64)
		}
		v.validators[netID][nodeID] = v.weight
		v.mu.Unlock()
	}

	// Track beacon connections for bootstrap
	if v.beacons != nil {
		_, isBeacon := v.beacons.GetValidator(constants.PrimaryNetworkID, nodeID)
		if isBeacon && constants.PrimaryNetworkID == netID {
			if atomic.AddInt64(&v.numConns, 1) >= v.requiredConns {
				v.onceOnSufficientlyConnected.Do(func() {
					if v.onSufficientlyConnected != nil {
						close(v.onSufficientlyConnected)
					}
				})
			}
		}
	}

	// Forward to underlying router
	v.Router.Connected(nodeID, nodeVersion, netID)
}

func (v *ValidatorManager) Disconnected(nodeID ids.NodeID) {
	// Remove from validator manager when sybil protection is disabled
	if v.sybilProtectionDisabled {
		// Remove from primary network
		err := v.vdrs.RemoveWeight(constants.PrimaryNetworkID, nodeID, v.weight)
		if err != nil {
			v.log.Debug("failed to remove validator weight on disconnect (may not exist)",
				log.Stringer("nodeID", nodeID),
				log.Reflect("error", err),
			)
		} else {
			v.log.Info("removed validator on disconnect (sybil protection disabled)",
				log.Stringer("nodeID", nodeID),
				log.Stringer("netID", constants.PrimaryNetworkID),
			)
		}

		// Also remove from all tracked network validator sets.
		for _, networkID := range v.trackedNetworks {
			if err := v.vdrs.RemoveWeight(networkID, nodeID, v.weight); err != nil {
				v.log.Debug("failed to remove network validator on disconnect",
					log.Stringer("nodeID", nodeID),
					log.Stringer("networkID", networkID),
				)
			}
		}

		// Also remove from local tracking
		v.mu.Lock()
		if v.validators[constants.PrimaryNetworkID] != nil {
			delete(v.validators[constants.PrimaryNetworkID], nodeID)
		}
		v.mu.Unlock()
	}

	// Track beacon disconnections
	if v.beacons != nil {
		if _, isBeacon := v.beacons.GetValidator(constants.PrimaryNetworkID, nodeID); isBeacon {
			atomic.AddInt64(&v.numConns, -1)
		}
	}

	// Forward to underlying router
	v.Router.Disconnected(nodeID)
}

// Router interface methods - forward to underlying router

func (v *ValidatorManager) AddChain(ctx context.Context, chainID ids.ID, h handler.Handler) {
	v.Router.AddChain(ctx, chainID, h)
}

func (v *ValidatorManager) Benched(chainID ids.ID, nodeID ids.NodeID) {
	v.Router.Benched(chainID, nodeID)
}

func (v *ValidatorManager) Unbenched(chainID ids.ID, nodeID ids.NodeID) {
	v.Router.Unbenched(chainID, nodeID)
}

func (v *ValidatorManager) HealthCheck(ctx context.Context) (interface{}, error) {
	return v.Router.HealthCheck(ctx)
}

func (v *ValidatorManager) Initialize(
	nodeID ids.NodeID,
	logger log.Logger,
	timeoutManager timer.AdaptiveTimeoutManager,
	gossipFrequency uint64,
	harshQuittersTime uint64,
	harshQuittersSlashingFraction uint64,
	appGossipValidatorSize uint64,
	appGossipNonValidatorSize uint64,
	gossipAcceptedFrontierSize uint64,
	appSendQueueSize uint64,
	peerNotConnectedF uint64,
	connectedPeers ...ids.NodeID,
) error {
	return v.Router.Initialize(
		nodeID,
		logger,
		timeoutManager,
		gossipFrequency,
		harshQuittersTime,
		harshQuittersSlashingFraction,
		appGossipValidatorSize,
		appGossipNonValidatorSize,
		gossipAcceptedFrontierSize,
		appSendQueueSize,
		peerNotConnectedF,
		connectedPeers...,
	)
}

func (v *ValidatorManager) HandleInbound(ctx context.Context, msg message.InboundMessage) {
	v.Router.HandleInbound(ctx, msg)
}

func (v *ValidatorManager) Shutdown(ctx context.Context) {
	v.Router.Shutdown(ctx)
}
