//go:build !android && !ohos

package main

import "github.com/sagernet/tailscale/net/netmon"

// Unset, tailscale looks the default route up for itself.
var defaultRoute func() (netmon.DefaultRouteDetails, error)
