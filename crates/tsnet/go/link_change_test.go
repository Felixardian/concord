//go:build ctstest

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/tailscale/derp"
	"github.com/sagernet/tailscale/ipn/store/mem"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/net/tsaddr"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/tsnet"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/logger"
	"github.com/sagernet/tailscale/wgengine/router"
)

// upLink is a link of this machine that is up and has addresses: the one that holds 127.0.0.1, or another.
func upLink(t *testing.T, loopback bool) string {
	t.Helper()
	links, err := netmon.GetInterfaceList()
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		addrs, err := link.Addrs()
		if err != nil || !link.IsUp() || link.IsLoopback() != loopback {
			continue
		}
		var held []netip.Prefix
		for _, addr := range addrs {
			if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
				held = append(held, prefix)
			}
		}
		if len(held) > 0 && tsaddr.PrefixesContainsIP(held, netip.MustParseAddr("127.0.0.1")) == loopback {
			return link.Name
		}
	}
	t.Skip("this machine has no such link")
	return ""
}

func setDefaultRoute(t *testing.T, route func() (netmon.DefaultRouteDetails, error)) {
	t.Helper()
	before := defaultRoute
	defaultRoute = route
	t.Cleanup(func() { defaultRoute = before })
}

type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) add(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logLines) count(part string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	found := 0
	for _, line := range l.lines {
		if strings.Contains(line, part) {
			found++
		}
	}
	return found
}

// The monitor is held while linkChanged runs, so what is rebound by then was rebound there.
func TestALinkChangeIsLeftToTheMonitorWhereTheHostNamesTheRoute(t *testing.T) {
	const rebind = "Rebind; defIf="
	for _, c := range []struct {
		name, route string
		asked       bool
		here, all   int
		monitor     string
	}{
		{"a new link that is up", upLink(t, true), true, 0, 1, "LinkChange: major"},
		{"no network", "", true, 0, 0, "LinkChange: minor"},
		{"a link the list does not have", "absent0", true, 0, 0, "LinkChange: minor"},
		{"a host that names none", "", false, 1, 1, "LinkChange: minor"},
	} {
		t.Run(c.name, func(t *testing.T) {
			testReset()
			named := func() (netmon.DefaultRouteDetails, error) {
				return netmon.DefaultRouteDetails{InterfaceName: c.route}, nil
			}
			if c.asked {
				setDefaultRoute(t, named)
			} else {
				setDefaultRoute(t, nil)
			}
			ctx, cancel := context.WithCancel(context.Background())
			n := &node{
				cb:        testCallbacks(),
				gate:      newGate(),
				ctx:       ctx,
				cancel:    cancel,
				tun:       testTun(),
				startDone: make(chan struct{}),
			}
			var changed atomic.Bool
			var logs logLines
			held := make(chan struct{})
			release := sync.OnceFunc(func() { close(held) })
			n.server = &tsnet.Server{
				Dir:        t.TempDir(),
				Hostname:   "test",
				ControlURL: deadControl,
				Ephemeral:  true,
				Tun:        n.tun,
				Router:     router.NewFake(logger.Discard),
				Store:      new(mem.Store),
				UserLogf:   logger.Discard,
				Logf: func(format string, args ...any) {
					if changed.Load() {
						logs.add(format, args...)
					}
				},
				DefaultRouteFunc: func() (netmon.DefaultRouteDetails, error) {
					if !changed.Load() {
						return netmon.DefaultRouteDetails{}, nil
					}
					<-held
					return named()
				},
			}
			n.backend = serverBackend{n}
			n.logins = n.newLogins()
			id := nextID.Add(1)
			nodesMu.Lock()
			nodes[id] = n
			nodesMu.Unlock()
			defer stopAndWatch(t, id)
			defer release()
			n.wg.Add(1)
			go n.run()
			<-n.startDone

			changed.Store(true)
			n.backend.linkChanged()
			if got := logs.count(rebind); got != c.here {
				t.Fatalf("linkChanged rebound %d times, want %d", got, c.here)
			}
			release()
			eventually(t, "the monitor", func() bool {
				return logs.count(c.monitor) > 0 && logs.count(rebind) >= c.all
			})
			if got := logs.count(rebind); got != c.all {
				t.Fatalf("one network change rebound %d times, want %d", got, c.all)
			}
		})
	}
}

func TestANodeLeavesTheRelayConnectionOfTheOldNetworkOnceTheHostNamesTheNewOne(t *testing.T) {
	var route atomic.Pointer[string]
	first, second := upLink(t, true), upLink(t, false)
	route.Store(&first)
	setDefaultRoute(t, func() (netmon.DefaultRouteDetails, error) {
		return netmon.DefaultRouteDetails{InterfaceName: *route.Load()}, nil
	})

	// It greets a node and then only reads, which is a live session to the node.
	greeting := key.NewNode().Public().AppendTo([]byte(derp.Magic))
	var sessions atomic.Int64
	relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			return
		}
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n")
		if derp.WriteFrame(buffered.Writer, derp.FrameServerKey, greeting) != nil {
			return
		}
		sessions.Add(1)
		_, _ = io.Copy(io.Discard, conn)
	}))
	defer relay.Close()

	control := startFakeControl(t, "tskey-auth-test")
	control.derp = &tailcfg.DERPMap{
		OmitDefaultRegions: true,
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {
			RegionID:   1,
			RegionCode: "test",
			Nodes: []*tailcfg.DERPNode{{
				Name:             "1a",
				RegionID:         1,
				HostName:         "127.0.0.1",
				IPv4:             "127.0.0.1",
				IPv6:             "none",
				STUNPort:         -1,
				DERPPort:         int(netip.MustParseAddrPort(relay.Listener.Addr().String()).Port()),
				InsecureForTests: true,
			}},
		}},
	}
	k := newKeyedNode(t, control)
	k.inMemory = true
	k.start("tskey-auth-test")
	k.waitIn()
	k.eventually("the relay connection", func() bool { return sessions.Load() > 0 })
	before := sessions.Load()

	route.Store(&second)
	testLinkChanged(k.h)
	k.eventually("a new relay connection", func() bool { return sessions.Load() > before })
}
