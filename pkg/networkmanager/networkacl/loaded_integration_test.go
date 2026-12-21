//go:build linux && networkacl_integration

// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func runTCPLatency(t *testing.T, address string) {
	conn, err := net.DialTimeout("tcp4", address, time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, aclTCPRoundTrip(conn, 64))
	fmt.Println(aclHelperConnected)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	var worst time.Duration
	for i := 0; i < 120; i++ {
		<-tick.C
		start := time.Now()
		require.NoError(t, aclTCPRoundTrip(conn, 64))
		worst = max(worst, time.Since(start))
	}
	fmt.Println(worst)
}

// Sample the actual published policy, not the duration of the post-publish GC.
func measureUpdate(t *testing.T, f *aclConformanceFixture, policy Policy) {
	t.Helper()
	link, err := net.InterfaceByName(f.binding.HostVeth)
	require.NoError(t, err)
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- f.manager.SetPolicy(f.binding.SandboxID, policy) }()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	var blocked time.Duration
	for {
		select {
		case err := <-done:
			require.NoError(t, err)
			t.Logf("update=%v sampled barrier=%v", time.Since(start), blocked)
			assert.Zero(t, blocked, "policy replacement must not block unrelated traffic")
			return
		case <-tick.C:
			var active policyV3Value
			require.NoError(t, f.manager.objects.Policies.Lookup(uint32(link.Index), &active))
			if active.UpdateBarrier != 0 {
				blocked += time.Millisecond
			}
		}
	}
}

func checkLoadedUpdate(t *testing.T, f *aclConformanceFixture, target TrafficRule, hits <-chan string) {
	topo := f.topology
	target.Proxy = true
	target.PeerPortFirst, target.PeerPortLast = 18080, 18080
	alias := peerRule(actionAllow, directionEgress, 6, topo.remoteAliasIP, 18081, 0)
	alias.PeerPrefix = 32
	policy := func() Policy {
		alias.Priority++
		return Policy{SchemaVersion: 2, Traffic: &TrafficPolicy{Mode: policyModeStateful, EgressDefaultAction: actionAllow, IngressDefaultAction: actionDeny, Rules: []TrafficRule{target, alias}}}
	}
	m := f.manager
	require.NoError(t, m.Register(f.binding, policy()))
	defer m.Remove(f.binding.SandboxID)
	flows := m.objects.Connections
	key := func(i int) connectionKey {
		return connectionKey{IfIndex: uint32(1000000 + i%32), Generation: 1, PeerIP: uint32(i + 1), Protocol: unix.IPPROTO_TCP}
	}
	n := 0
	defer func() {
		for i := 0; i < n; i++ {
			_ = flows.Delete(key(i))
		}
	}()
	for _, count := range []int{10000, 50000, 100000} {
		for ; n < count; n++ {
			require.NoError(t, flows.Update(key(n), connectionValue{ExpiresAt: ^uint64(0)}, ebpf.UpdateNoExist))
		}
		f.setPolicy(t, policy())
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			runLoadedTraffic(t, f, policy())
		})
	}
	// Publish a different path while the shared map is still populated.
	// The fresh SYN after publication must use the new rule even during GC.
	t.Run("SYN during cleanup", func(t *testing.T) {
		link, err := net.InterfaceByName(f.binding.HostVeth)
		require.NoError(t, err)
		index := uint32(link.Index)
		var before, active policyV3Value
		require.NoError(t, m.objects.Policies.Lookup(index, &before))
		target.PeerPortFirst, target.PeerPortLast = 18081, 18081
		next := policy()
		done := make(chan error, 1)
		go func() { done <- m.SetPolicy(f.binding.SandboxID, next) }()
		defer func() { require.NoError(t, <-done) }()
		require.Eventually(t, func() bool {
			return m.objects.Policies.Lookup(index, &active) == nil && active.Generation != before.Generation
		}, 3*time.Second, time.Millisecond)
		f.assertTCP(t, topo.remoteIP, 18081, true)
		require.Len(t, hits, 1)
		require.Equal(t, topo.remoteIP.String()+":18081", <-hits)
		t.Logf("SYN completed before SetPolicy returned: %t", len(done) == 0)
	})
	t.Run("retire old keys without restarting the walk", func(t *testing.T) {
		const retired = 2000000
		var keys [16]connectionKey
		for i := range keys {
			keys[i] = connectionKey{IfIndex: retired, Generation: 42, PeerIP: uint32(i + 1), Protocol: unix.IPPROTO_UDP}
			require.NoError(t, flows.Update(keys[i], connectionValue{}, ebpf.UpdateNoExist))
		}
		require.NoError(t, m.deleteDynamicStateLocked(retired, 42, 0))
		var v connectionValue
		for _, k := range keys {
			require.ErrorIs(t, flows.Lookup(k, &v), ebpf.ErrKeyNotExist)
		}
		require.NoError(t, flows.Lookup(key(n-1), &v))
	})
}

func runLoadedTraffic(t *testing.T, f *aclConformanceFixture, policy Policy) {
	topo := f.topology
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	tcp := aclHelperCommand(ctx, topo.sandboxNamespace, "tcp-latency", topo.remoteIP.String()+":18081", 64)
	out, err := tcp.StdoutPipe()
	require.NoError(t, err)
	tcp.Stderr = os.Stderr
	require.NoError(t, tcp.Start())
	lines := scanACLHelperLines(out)
	require.NoError(t, waitForACLHelperMarker(lines, aclHelperConnected, 3*time.Second))
	ping := exec.CommandContext(ctx, "ip", "netns", "exec", topo.sandboxNamespace, "ping", "-n", "-q", "-c", "120", "-i", "0.005", "-W", "1", topo.remoteIP.String())
	var result strings.Builder
	ping.Stdout = &result
	require.NoError(t, ping.Start())
	time.Sleep(180 * time.Millisecond)
	measureUpdate(t, f, policy)
	worst, err := time.ParseDuration(<-lines)
	require.NoError(t, err)
	require.NoError(t, tcp.Wait())
	require.NoError(t, ping.Wait())
	t.Logf("max TCP RTT=%v, ICMP: %s", worst, result.String())
	assert.Contains(t, result.String(), "120 received")
	assert.Less(t, worst, 150*time.Millisecond)
}
