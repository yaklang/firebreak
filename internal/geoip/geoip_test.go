package geoip

import "testing"

func TestBundledCityAndASNIPv4IPv6AndPrivateAddresses(t *testing.T) {
	r, err := Bundled()
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"} {
		got, ok := r.Lookup(ip)
		if !ok || len(got.Country) != 2 || got.ASN == 0 || got.Organization == "" {
			t.Fatalf("incomplete public address lookup %s: %+v", ip, got)
		}
	}
	for _, ip := range []string{"", "invalid", "127.0.0.1", "10.0.0.1", "192.168.1.1", "::1", "fc00::1", "224.0.0.1"} {
		if got, ok := r.Lookup(ip); ok {
			t.Fatalf("invented location for %s: %+v", ip, got)
		}
	}
}
