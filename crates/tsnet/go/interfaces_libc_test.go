//go:build ohos

package main

import "testing"

func TestAddresslessLinkDoesNotReadNetlink(t *testing.T) {
	links, err := interfaces()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, link := range links {
		if len(link.AltAddrs) > 0 {
			continue
		}
		found = true
		if link.AltAddrs == nil {
			t.Errorf("%s has nil AltAddrs, so Addrs asks net.Interface", link.Name)
		}
	}
	if !found {
		t.Skip("every link here has an address")
	}
}
