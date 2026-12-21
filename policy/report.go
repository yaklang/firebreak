package policy

// ValidPacketReport bounds the new aggregate dimensions before they reach Core
// persistence or the browser. Older paired nodes may omit traffic entirely.
func ValidPacketReport(report *PcapReport) bool {
	if report == nil {
		return true
	}
	if len(report.Rules) > 128 {
		return false
	}
	if report.Traffic == nil {
		return true
	}
	t := report.Traffic
	if len(t.Transports) > 8 || len(t.Protocols) > 64 || len(t.SignatureDiagnostics) > 8 {
		return false
	}
	for name := range t.SignatureDiagnostics {
		if len(name) > 48 {
			return false
		}
	}
	for _, rows := range [][]ProtocolTraffic{t.Transports, t.Protocols} {
		names := map[string]bool{}
		for _, row := range rows {
			if row.Protocol == "" || len(row.Protocol) > 48 || names[row.Protocol] {
				return false
			}
			names[row.Protocol] = true
		}
	}
	return true
}
