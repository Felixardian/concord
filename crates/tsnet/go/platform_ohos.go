//go:build ohos

package main

import "github.com/sagernet/tailscale/net/netmon"

func installPlatform() {
	netmon.RegisterInterfaceGetter(interfaces)
}
