// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package mesh

import (
	"context"
	"crypto"
	"crypto/rand"
	"github.com/luxfi/node/staking/binding/bindingtest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"

	consensusconfig "github.com/luxfi/consensus/config"
	"github.com/luxfi/constants"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/math/set"
	"github.com/luxfi/metric"
	"github.com/luxfi/net/endpoints"
	"github.com/luxfi/node/message"
	"github.com/luxfi/node/staking/binding"
	"github.com/luxfi/node/upgrade"
	"github.com/luxfi/node/version"
	validators "github.com/luxfi/validators"
	"github.com/luxfi/validators/uptime"
)

// pqNode is one node of a strict-PQ network: the classical staking identity
// newTestNetwork made, plus an ML-DSA key.
type pqNode struct {
	cfg  *Config
	key  *mldsa.PrivateKey
	pub  []byte
	cert []byte
	id   ids.NodeID // the certificate NodeID
	// logger receives the node's log output; nil discards it.
	logger log.Logger
}

// pqNodes makes n genesis stakers and the roster that grandfathers them all.
// The returned genesis declares every one of them.
func pqNodes(t *testing.T, n int, sunset int64) (*testDialer, []*testListener, []*pqNode, *binding.Roster, []byte) {
	d, ls, nodes, bs, genesis := pqBindings(t, n, sunset)
	roster, err := binding.NewRoster(nodes[0].cfg.NetworkID, bs)
	require.NoError(t, err)
	require.NoError(t, roster.Pin(bindingtest.Genesis))
	return d, ls, nodes, roster, genesis
}

func pqBindings(t *testing.T, n int, sunset int64) (*testDialer, []*testListener, []*pqNode, []binding.Binding, []byte) {
	t.Helper()
	dialer, listeners, nodeIDs, configs := newTestNetwork(t, n)
	nodes := make([]*pqNode, n)
	bs := make([]binding.Binding, n)
	decls := make([]declaration, n)
	for i := range nodes {
		key, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
		require.NoError(t, err)
		nodes[i] = &pqNode{cfg: configs[i], key: key, pub: key.PublicKey.Bytes(), id: nodeIDs[i]}
		nodes[i].cert = configs[i].TLSConfig.Certificates[0].Certificate[0]
		b, err := binding.Sign(configs[0].NetworkID, bindingtest.Genesis, configs[i].TLSKey.(crypto.Signer), nodes[i].cert, nodes[i].pub, sunset)
		require.NoError(t, err)
		bs[i] = *b
		decls[i] = declaration{nodeIDs[i], popFor(t, configs[i].BLSKey)}
	}
	return dialer, listeners, nodes, bs, genesisBytesFor(t, decls...)
}

// strict configures n for the strict-PQ profile, speaking as id.
func (n *pqNode) strict(id ids.NodeID, roster *binding.Roster, genesis []byte) {
	n.cfg.SecurityProfile = consensusconfig.StrictPQ()
	n.cfg.StakingMLDSA = n.key
	n.cfg.StakingMLDSAPub = n.pub
	n.cfg.MyNodeID = id
	n.cfg.Grandfather = roster
	n.cfg.GenesisBytes = genesis
	n.cfg.Beacons = validators.NewManager()
	n.cfg.Validators = validators.NewManager()
	n.cfg.TrackedChains = set.NewSet[ids.ID](0)
	n.cfg.UptimeCalculator = &uptime.NoOpCalculator{}
	n.cfg.PeerListPullGossipFreq = 100 * time.Millisecond
	n.cfg.PeerListNumValidatorIPs = 10
}

// started is a running network and the peers its handler has seen connect.
type started struct {
	net       *mesh
	mu        sync.Mutex
	connected set.Set[ids.NodeID]
	received  chan message.InboundMessage
}

func (s *started) peers() set.Set[ids.NodeID] {
	s.mu.Lock()
	defer s.mu.Unlock()
	return set.Of(s.connected.List()...)
}

func start(t *testing.T, dialer *testDialer, l *testListener, n *pqNode) *started {
	t.Helper()
	logger := n.logger
	if logger == nil {
		logger = log.NewNoOpLogger()
	}
	s := &started{connected: set.NewSet[ids.NodeID](0), received: make(chan message.InboundMessage, 16)}
	net, err := NewNetwork(
		n.cfg,
		upgrade.InitiallyActiveTime,
		newMessageCreator(t),
		metric.NewNoOpRegistry(),
		logger,
		l,
		dialer,
		&testHandler{
			networkInboundHandler: inboundHandlerFunc{f: func(_ context.Context, msg message.InboundMessage) { s.received <- msg }},
			ConnectedF: func(id ids.NodeID, _ *version.Application, _ ids.ID) {
				s.mu.Lock()
				s.connected.Add(id)
				s.mu.Unlock()
			},
			DisconnectedF: func(id ids.NodeID) {
				s.mu.Lock()
				s.connected.Remove(id)
				s.mu.Unlock()
			},
		},
	)
	require.NoError(t, err)
	s.net = net.(*mesh)
	return s
}

// run dispatches every network and closes them when the test ends.
func run(t *testing.T, ss ...*started) {
	t.Helper()
	eg := &errgroup.Group{}
	for _, s := range ss {
		eg.Go(s.net.Dispatch)
	}
	t.Cleanup(func() {
		for _, s := range ss {
			s.net.StartClose()
		}
		require.NoError(t, eg.Wait())
	})
}

func track(from, to *started, toNode *pqNode) {
	from.net.ManuallyTrack(toNode.cfg.MyNodeID, endpoints.NewIPEndpoint(toNode.cfg.MyIPPort.Get()))
}

// pair starts a and b, has a dial b, and reports whether a came to know b.
func pair(t *testing.T, d *testDialer, ls []*testListener, a, b *pqNode, wait time.Duration) (connected bool) {
	t.Helper()
	sa, sb := start(t, d, ls[0], a), start(t, d, ls[1], b)
	run(t, sa, sb)
	track(sa, sb, b)
	return eventually(wait, func() bool { return sa.peers().Contains(b.cfg.MyNodeID) && sb.peers().Contains(a.cfg.MyNodeID) })
}

func eventually(d time.Duration, f func() bool) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return f()
}

const (
	connectWait = 30 * time.Second // a positive case returns as soon as it holds
	refuseWait  = 3 * time.Second  // a negative case has to outlast a real handshake
)

// Five genesis stakers keep their certificate NodeIDs on the strict profile,
// connect in a full mesh, and exchange messages under those NodeIDs.
func TestGrandfather_FiveNodeStrictPQ(t *testing.T) {
	dialer, listeners, nodes, roster, genesis := pqNodes(t, 5, 1_000)
	ss := make([]*started, len(nodes))
	for i, n := range nodes {
		n.strict(n.id, roster, genesis)
		ss[i] = start(t, dialer, listeners[i], n)
	}
	run(t, ss...)
	for i := range ss {
		for j := range nodes {
			if i != j {
				track(ss[i], ss[j], nodes[j])
			}
		}
	}
	for i, s := range ss {
		want := set.NewSet[ids.NodeID](4)
		for j, n := range nodes {
			if i != j {
				want.Add(n.id)
			}
		}
		require.True(t, eventually(connectWait, func() bool { return s.peers().Equals(want) }),
			"node %d (%s) did not reach the four genesis NodeIDs; has %v", i, nodes[i].id, s.peers().List())
		// Peers are keyed by certificate NodeID, never by the ML-DSA-derived one.
		for _, n := range nodes {
			own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, n.pub)
			require.NoError(t, err)
			require.False(t, s.peers().Contains(own))
		}
	}

	// And they carry traffic: 0 asks 4.
	mc := newMessageCreator(t)
	get, err := mc.Get(ids.Empty, 1, time.Second, ids.Empty)
	require.NoError(t, err)
	to := set.Of(nodes[4].id)
	require.Equal(t, to, ss[0].net.Send(get, to, constants.PrimaryNetworkID, 0))
	select {
	case m := <-ss[4].received:
		require.Equal(t, message.GetOp, m.Op())
	case <-time.After(5 * time.Second):
		require.FailNow(t, "message from a grandfathered staker never arrived")
	}
}

// A stranger on the same strict profile, with only its own ML-DSA key, still
// joins under its own NodeID beside the grandfathered set.
func TestGrandfather_StrangerKeepsItsOwnID(t *testing.T) {
	d, ls, nodes, roster, genesis := pqNodes(t, 2, 1_000)
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, nodes[1].pub)
	require.NoError(t, err)
	// nodes[1] runs WITHOUT its binding: its key is not in the roster it holds,
	// and nothing about it is grandfathered.
	nodes[0].strict(nodes[0].id, roster, genesis)
	nodes[1].strict(own, roster, genesis)
	nodes[1].cfg.Grandfather = nil
	// The grandfathered peer's roster still binds nodes[1].pub to its cert ID,
	// so it resolves that key to the certificate NodeID and refuses `own`.
	require.False(t, pair(t, d, ls, nodes[0], nodes[1], refuseWait))
}

// No binding, no identity: a node holding a validator's certificate NodeID
// cannot reach it with a key that no binding names.
func TestGrandfather_ForgedClaimRefused(t *testing.T) {
	d, ls, nodes, roster, genesis := pqNodes(t, 3, 1_000)
	victim, honest, attacker := nodes[0], nodes[1], nodes[2]
	honest.strict(honest.id, roster, genesis)
	// The attacker claims the victim's NodeID with its own, unbound ML-DSA key
	// and its own TLS certificate, and even holds the victim's roster.
	attacker.strict(victim.id, roster, genesis)
	attacker.cfg.Grandfather = nil // its own roster would refuse to boot: its key is not in it
	require.False(t, pair(t, d, ls, honest, attacker, refuseWait))
}

// A stolen ML-DSA key and binding without the certificate key: the TLS
// certificate under the connection is not the bound NodeID's.
func TestGrandfather_StolenMLDSAKeyWithoutCertRefused(t *testing.T) {
	d, ls, nodes, roster, genesis := pqNodes(t, 3, 1_000)
	victim, honest, thief := nodes[0], nodes[1], nodes[2]
	honest.strict(honest.id, roster, genesis)
	// The thief holds the victim's ML-DSA key (and so the binding is valid for
	// it) but only its own certificate.
	thief.key, thief.pub = victim.key, victim.pub
	thief.strict(victim.id, roster, genesis)
	thief.cfg.Grandfather = nil // booting under the roster would refuse: wrong certificate
	require.False(t, pair(t, d, ls, honest, thief, refuseWait))
}

// A node booted with a binding for another staker's certificate does not start.
func TestGrandfather_NodeRefusesForeignBinding(t *testing.T) {
	_, ls, nodes, roster, genesis := pqNodes(t, 2, 1_000)
	nodes[1].strict(nodes[0].id, roster, genesis) // MyNodeID is not the one its key is bound to
	nodes[1].cfg.StakingMLDSA, nodes[1].cfg.StakingMLDSAPub = nodes[1].key, nodes[1].pub
	_, err := NewNetwork(nodes[1].cfg, upgrade.InitiallyActiveTime, newMessageCreator(t), metric.NewNoOpRegistry(),
		log.NewNoOpLogger(), ls[1], newTestDialer(), &testHandler{})
	require.ErrorContains(t, err, "is bound to")
}

// A roster that names a NodeID genesis never declared is refused at boot, even
// when its signature is good: grandfathering is for the genesis stakers.
func TestGrandfather_RosterOutsideGenesisRefused(t *testing.T) {
	d, ls, nodes, roster, _ := pqNodes(t, 2, 1_000)
	_ = d
	// Genesis declares only node 0.
	narrow := genesisBytesFor(t, declaration{nodes[0].id, popFor(t, nodes[0].cfg.BLSKey)})
	nodes[0].strict(nodes[0].id, roster, narrow)
	_, err := NewNetwork(nodes[0].cfg, upgrade.InitiallyActiveTime, newMessageCreator(t), metric.NewNoOpRegistry(),
		log.NewNoOpLogger(), ls[0], newTestDialer(), &testHandler{})
	require.ErrorIs(t, err, binding.ErrNotAStaker)
}

// Bindings on a network whose profile never uses ML-DSA identities are a
// mistake, and they are refused rather than ignored.
func TestGrandfather_RosterOnClassicalProfileRefused(t *testing.T) {
	_, ls, nodes, roster, genesis := pqNodes(t, 1, 1_000)
	nodes[0].strict(nodes[0].id, roster, genesis)
	nodes[0].cfg.SecurityProfile = nil
	_, err := NewNetwork(nodes[0].cfg, upgrade.InitiallyActiveTime, newMessageCreator(t), metric.NewNoOpRegistry(),
		log.NewNoOpLogger(), ls[0], newTestDialer(), &testHandler{})
	require.ErrorIs(t, err, errRosterOnClassical)
}

// On a classical-compat network the config layer hands the mesh no roster, and
// nodes that hold ML-DSA keys still handshake as bare TLS under their
// certificate NodeIDs: inert bindings change nothing on the wire.
func TestGrandfather_ClassicalCompatHandshakeUnchanged(t *testing.T) {
	d, ls, nodes, _, genesis := pqNodes(t, 2, 1_000)
	for _, n := range nodes {
		n.strict(n.id, nil, genesis)
		n.cfg.SecurityProfile = nil
	}
	require.True(t, pair(t, d, ls, nodes[0], nodes[1], 10*time.Second))
}

// A staker that speaks classical only is refused by a strict network, with or
// without a binding: the binding adds a key to the handshake, it never removes
// the handshake.
func TestGrandfather_ClassicalOnlyPeerRefused(t *testing.T) {
	d, ls, nodes, roster, genesis := pqNodes(t, 2, 1_000)
	nodes[0].strict(nodes[0].id, roster, genesis)
	classical := nodes[1]
	classical.cfg.SecurityProfile = nil // no PQ handshake: bare TLS under its certificate NodeID
	classical.cfg.GenesisBytes = genesis
	classical.cfg.Beacons = validators.NewManager()
	classical.cfg.Validators = validators.NewManager()
	classical.cfg.TrackedChains = set.NewSet[ids.ID](0)
	classical.cfg.UptimeCalculator = &uptime.NoOpCalculator{}
	require.False(t, pair(t, d, ls, nodes[0], classical, refuseWait))
}

// The binding ends at its sunset: a P-chain at or past it resolves the key to
// its own NodeID, so a claim of the certificate NodeID is refused.
func TestGrandfather_SunsetEndsBinding(t *testing.T) {
	for _, tc := range []struct {
		name string
		now  int64
		want bool
	}{{"before", 999, true}, {"at sunset", 1_000, false}, {"after", 5_000, false}} {
		t.Run(tc.name, func(t *testing.T) {
			d, ls, nodes, roster, genesis := pqNodes(t, 2, 1_000)
			nodes[0].strict(nodes[0].id, roster, genesis)
			nodes[1].strict(nodes[1].id, roster, genesis)
			roster.Attach(bindingtest.Chain(roster, func() time.Time { return bindingtest.Unix(tc.now) }, func() bool { return false }))
			require.Equal(t, tc.want, pair(t, d, ls, nodes[0], nodes[1], refuseWait))
		})
	}
}

// Past the sunset the binding is kept while more than a tenth of the stake is bound.
func TestGrandfather_SunsetHeldByStake(t *testing.T) {
	d, ls, nodes, roster, genesis := pqNodes(t, 2, 1_000)
	nodes[0].strict(nodes[0].id, roster, genesis)
	nodes[1].strict(nodes[1].id, roster, genesis)
	roster.Attach(bindingtest.Chain(roster, func() time.Time { return bindingtest.Unix(9_000) }, func() bool { return true }))
	require.True(t, pair(t, d, ls, nodes[0], nodes[1], refuseWait))
}

// A key is one identity: while its binding stands it is not also its own NodeID.
func TestGrandfather_NoDoubleIdentity(t *testing.T) {
	d, ls, nodes, roster, genesis := pqNodes(t, 2, 1_000)
	own, _, err := ids.NodeIDSchemeMLDSA65.DeriveMLDSA(ids.Empty, nodes[1].pub)
	require.NoError(t, err)
	nodes[0].strict(nodes[0].id, roster, genesis)
	nodes[1].strict(own, nil, genesis) // claims its ML-DSA NodeID while still bound
	roster.Attach(bindingtest.Chain(roster, func() time.Time { return bindingtest.Unix(10) }, func() bool { return false }))
	require.False(t, pair(t, d, ls, nodes[0], nodes[1], refuseWait))
}

// A connection made under a binding is closed at its sunset, so that it must
// handshake again and is refused.
func TestGrandfather_SunsetClosesOpenConnections(t *testing.T) {
	dialer, listeners, nodes, roster, genesis := pqNodes(t, 2, 1_000)
	var now atomic.Int64
	now.Store(10)
	roster.Attach(bindingtest.Chain(roster, func() time.Time { return bindingtest.Unix(now.Load()) }, func() bool { return false }))
	ss := make([]*started, 2)
	for i, n := range nodes {
		n.strict(n.id, roster, genesis)
		ss[i] = start(t, dialer, listeners[i], n)
	}
	run(t, ss...)
	track(ss[0], ss[1], nodes[1])
	require.True(t, eventually(connectWait, func() bool { return ss[0].peers().Contains(nodes[1].id) }))

	now.Store(1_000)
	ss[0].net.checkBindings()
	require.True(t, eventually(connectWait, func() bool { return !ss[0].peers().Contains(nodes[1].id) }),
		"the connection made under the binding outlived its sunset")
}
