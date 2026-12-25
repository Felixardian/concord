//go:build ctstest

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
	"golang.org/x/net/dns/dnsmessage"
)

func TestAServiceIsReachedByNameWithoutAcceptRoutes(t *testing.T) {
	service := netip.MustParseAddr("100.100.20.5")
	host := startWireGuardPeer(t)
	control := startFakeControl(t, "tskey-auth-test")
	own := netip.MustParsePrefix("100.64.0.2/32")
	control.peers = []*tailcfg.Node{{
		ID:        2,
		StableID:  "n2",
		User:      1,
		Name:      "host.fake.test.",
		Key:       host.key.Public(),
		Addresses: []netip.Prefix{own},
		AllowedIPs: []netip.Prefix{
			own, netip.PrefixFrom(service, 32), netip.MustParsePrefix("10.9.0.0/16"),
		},
		PrimaryRoutes: []netip.Prefix{
			netip.PrefixFrom(service, 32), netip.MustParsePrefix("10.9.0.0/16"),
		},
		Endpoints:         []netip.AddrPort{host.endpoint},
		IsWireGuardOnly:   true,
		MachineAuthorized: true,
		Cap:               151,
	}}
	control.dns = &tailcfg.DNSConfig{
		Proxied:      true,
		Domains:      []string{"fake.test"},
		ExtraRecords: []tailcfg.DNSRecord{{Name: "web.fake.test.", Value: service.String()}},
	}
	config, err := json.Marshal(map[string]any{
		"hostname":        "test",
		"control_url":     control.server.URL,
		"auth_key":        "tskey-auth-test",
		"state_dir":       t.TempDir(),
		"state_in_memory": true,
		"ephemeral":       true,
		"accept_routes":   false,
	})
	if err != nil {
		t.Fatal(err)
	}

	testReset()
	h := startNode(t, string(config))
	defer stopAndWatch(t, h)
	n := testNode(h)
	var nodeKey key.NodePublic
	eventually(t, "the node to ask for its netmap", func() bool {
		nodeKey = control.nodeKey()
		return !nodeKey.IsZero()
	})
	var got digest
	waitNetmap(t, "a digest with the peer and the service's name", func() bool {
		got = digest{}
		return json.Unmarshal([]byte(testLastNetmap()), &got) == nil && len(got.Peers) == 1 && len(got.DNS.Extra) == 1
	})
	peer := got.Peers[0]
	if !slices.Equal(peer.HostedAddrs, []string{service.String()}) || !slices.Equal(peer.Addrs, []string{own.Addr().String()}) {
		t.Fatalf("the service's address is the peer's to answer for and not its own: %+v", peer)
	}
	if len(peer.Routes) != 0 {
		t.Fatalf("subnet routes without accept-routes: %v", peer.Routes)
	}

	answer := answerOf(t, n, "web.fake.test.", dnsmessage.TypeA)
	if len(answer.Answers) != 1 {
		t.Fatalf("the service's name: %+v", answer)
	}
	if a, ok := answer.Answers[0].Body.(*dnsmessage.AResource); !ok || netip.AddrFrom4(a.A) != service {
		t.Fatalf("the service's name: %+v", answer.Answers)
	}

	if err := host.dev.IpcSet(fmt.Sprintf("public_key=%s\nallowed_ip=100.64.0.1/32\n", nodeKey.UntypedHexString())); err != nil {
		t.Fatal(err)
	}
	syn := buildTCPv4(1, 0x02, nil)
	copy(syn[12:16], []byte{100, 64, 0, 1})
	copy(syn[16:20], service.AsSlice())
	deadline := time.Now().Add(60 * time.Second)
	for {
		host.mu.Lock()
		// The addresses are compared alone: the checksums of this packet are not made right.
		delivered := slices.ContainsFunc(host.delivered, func(p []byte) bool {
			return len(p) == len(syn) && bytes.Equal(p[12:20], syn[12:20])
		})
		host.mu.Unlock()
		if delivered {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no packet for the service reached its host (failure: %s)", testLastFailure())
		}
		n.tun.push([][]byte{syn}, nil)
		time.Sleep(100 * time.Millisecond)
	}
}
