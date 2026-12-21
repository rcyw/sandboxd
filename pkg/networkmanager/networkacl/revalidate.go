// Copyright (c) 2026 Ant Group Corporation.
// SPDX-License-Identifier: Apache-2.0

package networkacl

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// An address can serve multiple domains, and an old connection may outlive
// its DNS grant. Remember which names could have selected that address, never
// their permissions. At the bound, treat any domain as potentially relevant.
type tcpNames struct {
	byIP  map[netip.Addr]map[string]struct{}
	count int
}

func (n *tcpNames) observe(grants []persistedDomainGrant) {
	if n == nil || n.count > maxDerivedDomainGrants {
		return
	}
	for _, g := range grants {
		addr, err := netip.ParseAddr(g.IP)
		if err != nil {
			continue
		}
		if _, known := n.byIP[addr][g.Question]; known {
			continue
		}
		n.count++
		if n.count > maxDerivedDomainGrants {
			n.byIP = nil
			return
		}
		if n.byIP == nil {
			n.byIP = make(map[netip.Addr]map[string]struct{})
		}
		if n.byIP[addr] == nil {
			n.byIP[addr] = make(map[string]struct{})
		}
		n.byIP[addr][g.Question] = struct{}{}
	}
}

func (n *tcpNames) relevant(peer netip.Addr, s tcpSelector) bool {
	if n == nil || n.count > maxDerivedDomainGrants || s.domain == "" {
		return true
	}
	names := n.byIP[peer]
	if !s.wildcard {
		_, ok := names[s.domain]
		return ok
	}
	for name := range names {
		if domainMatches(name, s.domain, true) {
			return true
		}
	}
	return false
}

// A TCP decision depends only on the applicable direction, address and ports.
// Compare selectors before consulting transient DNS answers. An expired answer
// cannot authorize a SYN, but losing it is not a policy change for a live flow.
type tcpSelector struct {
	network                                    netip.Prefix
	domain                                     string
	wildcard, proxy                            bool
	direction, action                          uint8
	priority                                   uint32
	peerFirst, peerLast, localFirst, localLast uint16
}

func (s tcpSelector) matches(direction uint8, peer netip.Addr, port, local uint16) bool {
	return s.direction == direction && (!s.network.IsValid() || s.network.Contains(peer)) &&
		(s.peerFirst == 0 || s.peerFirst <= port && port <= s.peerLast) &&
		(s.localFirst == 0 || s.localFirst <= local && local <= s.localLast)
}

func (s tcpSelector) sameDNS(old, next Policy) bool {
	if s.wildcard {
		return reflect.DeepEqual(old.DNS, next.DNS)
	}
	return old.AllowDNS(s.domain) == next.AllowDNS(s.domain)
}

func selectorForTCP(r TrafficRule) tcpSelector {
	s := tcpSelector{domain: r.PeerDomain, wildcard: r.PeerWildcard, proxy: r.Proxy, action: r.Action, priority: r.Priority}
	s.peerFirst, s.peerLast = r.PeerPorts()
	s.localFirst, s.localLast = r.SandboxPorts()
	if !r.PeerAny && r.PeerDomain == "" {
		s.network = netip.PrefixFrom(netip.AddrFrom4(r.PeerIP), int(r.PeerPrefix)).Masked()
	}
	return s
}

func tcpSelectors(p *TrafficPolicy) map[tcpSelector]struct{} {
	out := make(map[tcpSelector]struct{})
	for _, r := range p.Rules {
		if r.Protocol != 0 && r.Protocol != unix.IPPROTO_TCP {
			continue
		}
		s := selectorForTCP(r)
		for _, direction := range r.Directions {
			s.direction = direction
			out[s] = struct{}{}
		}
	}
	return out
}

type tcpUpdate struct {
	names          *tcpNames
	previous, next *TrafficPolicy
	changed        []tcpSelector
	grants         map[int]map[string]int64
}

func newTCPUpdate(old, next persistedEntry) (tcpUpdate, error) {
	grants, err := compileIPSetGrants(next)
	if err != nil {
		return tcpUpdate{}, err
	}
	u := tcpUpdate{next: next.Policy.Traffic, grants: grants}
	if old.Incarnation != next.Incarnation || !next.Policy.RequiresProxy() {
		return u, nil
	}
	u.names = old.tcpNames
	u.previous = old.Policy.Traffic
	before, after := tcpSelectors(u.previous), tcpSelectors(u.next)
	for s := range before {
		_, same := after[s]
		if !same || s.domain != "" && !s.sameDNS(old.Policy, next.Policy) {
			u.changed = append(u.changed, s)
		}
		delete(after, s)
	}
	for s := range after {
		u.changed = append(u.changed, s)
	}
	return u, nil
}

func (u tcpUpdate) unchanged(direction uint8, addr netip.Addr, port, local uint16) bool {
	if u.previous == nil || u.previous.ActionFor(direction) != u.next.ActionFor(direction) {
		return false
	}
	for _, s := range u.changed {
		if s.matches(direction, addr, port, local) && u.names.relevant(addr, s) {
			return false
		}
	}
	return true
}

func (u tcpUpdate) retain(direction uint8, peer net.IP, peerPort, localPort uint16, wasProxy bool) bool {
	addr, ok := netip.AddrFromSlice(peer)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if u.unchanged(direction, addr, peerPort, localPort) {
		return true
	}
	action := u.next.ActionFor(direction)
	var priority uint32
	var proxy, matched bool
	peerIP := peer.String()
	for i, r := range u.next.Rules {
		if (r.Protocol != 0 && r.Protocol != unix.IPPROTO_TCP) || !containsDirection(r.Directions, direction) {
			continue
		}
		s := selectorForTCP(r)
		s.direction = direction
		if !s.matches(direction, addr, peerPort, localPort) || s.domain != "" && u.grants[i][peerIP] == 0 {
			continue
		}
		proxy = proxy || r.Proxy
		if !matched || r.Priority > priority || (r.Priority == priority && r.Action == actionDeny) {
			action, priority, matched = r.Action, r.Priority, true
		}
	}
	return action == actionAllow && proxy == wasProxy
}

// Revalidate before publishing the generation, while this endpoint's TC
// programs are on the existing update barrier. Never insert a missing key:
// a new SYN must establish its own path. Rollback goes through applyLocked.
func (m *Manager) revalidateTCP(old, next persistedEntry, active policyV3Value) error {
	update, err := newTCPUpdate(old, next)
	if err != nil {
		return err
	}
	blocked, err := m.beginDomainGrantUpdateLocked(old)
	if err != nil {
		return err
	}
	if blocked == nil {
		return fmt.Errorf("active policy changed before TCP revalidation")
	}
	const (
		direct = 0x01000000
		proxy  = 0x02000000
		reply  = 0x03000000
	)
	var k connectionKey
	var v connectionValue
	// Finish the walk before deleting entries. Removing the iterator's
	// cursor can restart a hash walk and revisit already updated keys.
	flows := make(map[connectionKey]connectionValue)
	connections := m.objects.Connections
	it := connections.Iterate()
	for it.Next(&k, &v) {
		if k.IfIndex == uint32(old.IfIndex) && k.Generation == active.TCPIncarnation && k.Protocol == unix.IPPROTO_TCP {
			flows[k] = v
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for k, v := range flows {
		direction := directionEgress
		if v.Path == reply {
			direction = directionIngress
		}
		valid := v.PolicyGeneration == active.Generation && (v.Path == direct || v.Path == proxy || v.Path == reply)
		if valid && update.retain(direction, uint32IPv4(k.PeerIP), networkPort(k.PeerPort), networkPort(k.SandboxPort), v.Path == proxy) {
			v.PolicyGeneration = next.Generation
			err = connections.Update(&k, &v, ebpf.UpdateExist)
		} else {
			err = connections.Delete(&k)
		}
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}
