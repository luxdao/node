// Copyright (C) 2019-2025, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/luxfi/ids"
	"github.com/luxfi/log"
	"github.com/luxfi/math/set"
	"github.com/luxfi/metric"
	"github.com/luxfi/net/endpoints"
	"github.com/luxfi/node/mesh/peer"
	"github.com/luxfi/node/staking"
	"github.com/luxfi/node/upgrade"
	validators "github.com/luxfi/validators"
	"github.com/luxfi/validators/uptime"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type pipeDialer struct{}

func (pipeDialer) DialEndpoint(context.Context, endpoints.Endpoint) (net.Conn, error) {
	c, _ := net.Pipe()
	return c, nil
}

func (pipeDialer) Dial(context.Context, netip.AddrPort) (net.Conn, error) {
	c, _ := net.Pipe()
	return c, nil
}

type failingUpgrader struct {
	err    error
	cancel context.CancelFunc
}

func (u failingUpgrader) Upgrade(net.Conn) (ids.NodeID, net.Conn, *staking.Certificate, error) {
	u.cancel()
	return ids.EmptyNodeID, nil, nil, u.err
}

var _ peer.Upgrader = failingUpgrader{}

// A failed outbound upgrade logs the remote endpoint, the failed stage and
// the error. Before the fix these fields were zap.Fields handed to a logger
// that drops them, so the line carried none.
func TestDialEndpointOnlyUpgradeFailureLogsEndpointStageAndError(t *testing.T) {
	require := require.New(t)

	var out syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	metrics, err := newMetrics(metric.NewNoOpRegistry(), nil)
	require.NoError(err)

	n := &mesh{
		config:     &Config{InitialReconnectDelay: time.Hour, MaxReconnectDelay: time.Hour},
		peerConfig: &peer.Config{Log: log.NewWriter(&out)},
		metrics:    metrics,
		dialer:     pipeDialer{},
		clientUpgrader: failingUpgrader{
			err:    errors.New("tls: bad certificate"),
			cancel: cancel,
		},
		onCloseCtx: ctx,
	}
	endpoint := endpoints.NewIPEndpoint(netip.MustParseAddrPort("203.0.113.7:9651"))

	n.dialEndpointOnly(newTrackedIP(endpoint))

	var line string
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.Contains(l, "upgrade failed") {
			line = l
		}
	}
	require.NotEmpty(line, "no failure line in: %s", out.String())
	require.Contains(line, `"endpoint":"203.0.113.7:9651"`, line)
	require.Contains(line, `"stage":"`+stageTLS+`"`, line)
	require.Contains(line, "tls: bad certificate", line)
}

func TestUpgradeFailureFieldsTLSNodeIDOnlyWhenKnown(t *testing.T) {
	require := require.New(t)
	id := ids.GenerateTestNodeID()

	var known, unknown syncBuffer
	log.NewWriter(&known).Warn("x", upgradeFailureFields("198.51.100.1:9651",
		&upgradeError{Stage: stagePQHandshake, TLSNodeID: id, Err: errors.New("roster mismatch")})...)
	log.NewWriter(&unknown).Warn("x", upgradeFailureFields("198.51.100.1:9651",
		&upgradeError{Stage: stageTLS, Err: errors.New("boom")})...)

	require.Contains(known.String(), `"tlsNodeID":"`+id.String()+`"`)
	require.Contains(known.String(), `"stage":"`+stagePQHandshake+`"`)
	require.Contains(known.String(), `"endpoint":"198.51.100.1:9651"`)
	require.Contains(known.String(), "roster mismatch")
	require.NotContains(unknown.String(), "NodeID")
	require.Contains(unknown.String(), `"stage":"`+stageTLS+`"`)
}

func TestUpgradeErrorUnwrapsToCause(t *testing.T) {
	cause := errors.New("cause")
	require.ErrorIs(t, &upgradeError{Stage: stageTLS, Err: cause}, cause)
}

// luxfi/log drops go.uber.org/zap fields silently, so no non-test source file
// under mesh/ (any depth) may import zap: every such field was a lost log
// attribute.
func TestMeshDoesNotUseZapFieldsWithLuxLogger(t *testing.T) {
	require.NoError(t, filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			require.False(t, strings.HasPrefix(p, "go.uber.org/zap"), "%s imports %s", path, p)
		}
		return nil
	}))
}

// logLines returns the JSON log lines whose message is msg.
func logLines(t *testing.T, out *syncBuffer, msg string) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for _, l := range strings.Split(out.String(), "\n") {
		if !strings.Contains(l, msg) {
			continue
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &m), l)
		lines = append(lines, m)
	}
	return lines
}

// A strict node dialling a classical-only peer fails in the PQ handshake, not
// in TLS: the dial line names that stage, the endpoint, the NodeID it dialled
// and the TLS-derived one under its own key.
func TestDialUpgradeFailureNamesPQStageAndPeer(t *testing.T) {
	d, ls, nodes, roster, genesis := pqNodes(t, 2, 1_000)
	var out syncBuffer
	nodes[0].logger = log.NewWriter(&out)
	nodes[0].strict(nodes[0].id, roster, genesis)
	classical := nodes[1]
	classical.cfg.SecurityProfile = nil
	classical.cfg.GenesisBytes = genesis
	classical.cfg.Beacons = validators.NewManager()
	classical.cfg.Validators = validators.NewManager()
	classical.cfg.TrackedChains = set.NewSet[ids.ID](0)
	classical.cfg.UptimeCalculator = &uptime.NoOpCalculator{}

	sa, sb := start(t, d, ls[0], nodes[0]), start(t, d, ls[1], classical)
	run(t, sa, sb)
	track(sa, sb, classical)

	var lines []map[string]any
	require.True(t, eventually(10*time.Second, func() bool {
		lines = logLines(t, &out, "[DIAL] UPGRADE FAILED")
		return len(lines) > 0
	}))
	l := lines[0]
	require.Equal(t, stagePQHandshake, l["stage"])
	require.Equal(t, classical.cfg.MyIPPort.Get().String(), l["endpoint"])
	require.Equal(t, classical.id.String(), l["nodeID"], "nodeID must be the peer dialled")
	require.NotEmpty(t, l["tlsNodeID"])
	require.NotEmpty(t, l["error"])
}

// The same failure seen by the strict node as the acceptor: the inbound line
// carries the stage and the remote address.
func TestInboundUpgradeFailureNamesStageAndRemote(t *testing.T) {
	d, ls, nodes, roster, genesis := pqNodes(t, 2, 1_000)
	var out syncBuffer
	nodes[0].logger = log.NewWriter(&out)
	nodes[0].cfg.ReadHandshakeTimeout = time.Second
	nodes[0].strict(nodes[0].id, roster, genesis)
	classical := nodes[1]
	classical.cfg.SecurityProfile = nil
	classical.cfg.GenesisBytes = genesis
	classical.cfg.Beacons = validators.NewManager()
	classical.cfg.Validators = validators.NewManager()
	classical.cfg.TrackedChains = set.NewSet[ids.ID](0)
	classical.cfg.UptimeCalculator = &uptime.NoOpCalculator{}

	sa, sb := start(t, d, ls[0], nodes[0]), start(t, d, ls[1], classical)
	run(t, sa, sb)
	track(sb, sa, nodes[0]) // the classical node dials the strict one

	var lines []map[string]any
	require.True(t, eventually(10*time.Second, func() bool {
		lines = logLines(t, &out, "failed to upgrade connection")
		for _, l := range lines {
			if l["direction"] == "inbound" {
				lines = []map[string]any{l}
				return true
			}
		}
		return false
	}), out.String())
	l := lines[0]
	require.Equal(t, stagePQHandshake, l["stage"])
	require.NotEmpty(t, l["endpoint"])
	require.NotEmpty(t, l["error"])
}

func bootStrict(t *testing.T, withRoster, strict bool) string {
	t.Helper()
	_, ls, nodes, roster, genesis := pqNodes(t, 2, 1_000)
	if !withRoster {
		roster = nil
	}
	nodes[0].strict(nodes[0].id, roster, genesis)
	if !strict {
		nodes[0].cfg.SecurityProfile = nil
	}
	var out syncBuffer
	_, err := NewNetwork(nodes[0].cfg, upgrade.InitiallyActiveTime, newMessageCreator(t), metric.NewNoOpRegistry(),
		log.NewWriter(&out), ls[0], newTestDialer(), &testHandler{})
	require.NoError(t, err)
	return out.String()
}

// A strict-profile node with genesis stakers and no roster warns once, naming
// the flags and the KMS field that supply it.
func TestNoRoster_StrictNodeWarnsNamingSources(t *testing.T) {
	got := bootStrict(t, false, true)
	require.Contains(t, got, "no genesis staker roster loaded")
	require.Contains(t, got, "--staking-grandfather-bindings-file")
	require.Contains(t, got, "--staking-grandfather-roster-digest")
	require.Contains(t, got, "pq_bindings")
	require.Equal(t, 1, strings.Count(got, "no genesis staker roster loaded"))
}

func TestNoRoster_NoWarningWhenRosterLoaded(t *testing.T) {
	require.NotContains(t, bootStrict(t, true, true), "no genesis staker roster loaded")
}

func TestNoRoster_NoWarningOnClassicalProfile(t *testing.T) {
	require.NotContains(t, bootStrict(t, false, false), "no genesis staker roster loaded")
}
