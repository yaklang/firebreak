//go:build !linux

package caphelper

import (
	"bufio"
	"os"
	"strings"
)

// ProcStatus holds the capability and no-new-privileges fields parsed from
// /proc/self/status.
type ProcStatus struct {
	CapEff      uint64
	CapPrm      uint64
	NoNewPrivs  bool
	EffectiveOK bool
}

// ParseProcStatus parses /proc/<pid>/status text into capability fields.
// On non-Linux platforms no procfs capability data is available, so this still
// parses any matching lines for testability.
func ParseProcStatus(text string) ProcStatus {
	var out ProcStatus
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.HasPrefix(line, "CapEff:"):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			var v uint64
			if _, err := fmtSscanHex(raw, &v); err == nil {
				out.CapEff = v
				out.EffectiveOK = true
			}
		case strings.HasPrefix(line, "NoNewPrivs:"):
			out.NoNewPrivs = strings.HasSuffix(line, "1")
		}
	}
	return out
}

func fmtSscanHex(s string, out *uint64) (int, error) {
	var v uint64
	for _, r := range s {
		v <<= 4
		switch {
		case r >= '0' && r <= '9':
			v |= uint64(r - '0')
		case r >= 'a' && r <= 'f':
			v |= uint64(r-'a') + 10
		case r >= 'A' && r <= 'F':
			v |= uint64(r-'A') + 10
		default:
			return 0, os.ErrInvalid
		}
	}
	*out = v
	return len(s), nil
}

func ReadSelfProcStatus() ProcStatus { return ProcStatus{} }

func SelfHasCapNetRaw() bool    { return os.Geteuid() == 0 }
func SelfHasCapNetAdmin() bool  { return os.Geteuid() == 0 }
func SelfCanPromiscuous() bool  { return os.Geteuid() == 0 }
func SelfCapEffHex() string     { return "0000000000000000" }
func SelfNoNewPrivs() bool      { return false }
