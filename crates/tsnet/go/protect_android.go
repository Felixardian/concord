package main

import (
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/net/netns"
)

func installPlatform() {
	// tailscale opens some sockets through netns instead of the dialers it was given (port
	// mapping, netcheck); Android's VpnService needs every one protected.
	netns.SetAndroidProtectFunc(protectAny)
	netmon.RegisterInterfaceGetter(interfaces)
}
