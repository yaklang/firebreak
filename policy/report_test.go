package policy

import (
	"strings"
	"testing"
)

func TestPacketReportDimensionsCannotAmplifyBrowserOrDatabaseWork(t *testing.T) {
	if !ValidPacketReport(nil) || !ValidPacketReport(&PcapReport{}) {
		t.Fatal("older reports rejected")
	}
	for _, traffic := range []*PacketTraffic{{Protocols: make([]ProtocolTraffic, 65)}, {Transports: make([]ProtocolTraffic, 9)}, {Protocols: []ProtocolTraffic{{Protocol: strings.Repeat("x", 49)}}}, {Protocols: []ProtocolTraffic{{Protocol: "http"}, {Protocol: "http"}}}} {
		if ValidPacketReport(&PcapReport{Traffic: traffic}) {
			t.Fatal("unbounded report accepted")
		}
	}
	if !ValidPacketReport(&PcapReport{Traffic: &PacketTraffic{Protocols: []ProtocolTraffic{{Protocol: "http"}, {Protocol: "dns"}}}}) {
		t.Fatal("legitimate bounded report rejected")
	}
}
