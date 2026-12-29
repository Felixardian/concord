//go:build ohos

package main

// #include <stddef.h>
import "C"

import (
	"sync/atomic"

	"github.com/sagernet/tailscale/net/netmon"
)

func installPlatform() {
	netmon.RegisterInterfaceGetter(interfaces)
}

var defaultInterface atomic.Pointer[string]

// cts_default_interface names the interface of the device's default network, empty when it has
// none: an app may not read the routes. A node rereads it when cts_link_changed tells it to.
//
//export cts_default_interface
func cts_default_interface(name *C.char, length C.size_t) {
	given := C.GoStringN(name, C.int(length))
	defaultInterface.Store(&given)
}

func defaultRoute() (netmon.DefaultRouteDetails, error) {
	if name := defaultInterface.Load(); name != nil {
		return netmon.DefaultRouteDetails{InterfaceName: *name}, nil
	}
	return netmon.DefaultRouteDetails{}, nil
}
