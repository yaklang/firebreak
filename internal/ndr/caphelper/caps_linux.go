//go:build linux

package caphelper

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

const (
	capNetRaw   = 13
	capNetAdmin = 12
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
func ParseProcStatus(text string) ProcStatus {
	var out ProcStatus
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.HasPrefix(line, "CapEff:"):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			if v, err := strconv.ParseUint(raw, 16, 64); err == nil {
				out.CapEff = v
				out.EffectiveOK = true
			}
		case strings.HasPrefix(line, "CapPrm:"):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "CapPrm:"))
			if v, err := strconv.ParseUint(raw, 16, 64); err == nil {
				out.CapPrm = v
			}
		case strings.HasPrefix(line, "NoNewPrivs:"):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "NoNewPrivs:"))
			if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
				out.NoNewPrivs = v != 0
			}
		}
	}
	return out
}

// ReadSelfProcStatus reads /proc/self/status for the current process.
func ReadSelfProcStatus() ProcStatus {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return ProcStatus{}
	}
	return ParseProcStatus(string(b))
}

func hasCapBit(eff uint64, bit uint) bool {
	if eff&(uint64(1)<<bit) != 0 {
		return true
	}
	// Treat EUID 0 with a non-empty effective capability set as having capture
	// capability for legacy/container environments where CapEff parsing may be
	// unavailable or restricted.
	return os.Geteuid() == 0 && eff != 0
}

// SelfHasCapNetRaw reports whether the current process has CAP_NET_RAW.
func SelfHasCapNetRaw() bool {
	return hasCapBit(ReadSelfProcStatus().CapEff, capNetRaw)
}

// SelfHasCapNetAdmin reports whether the current process has CAP_NET_ADMIN.
func SelfHasCapNetAdmin() bool {
	return hasCapBit(ReadSelfProcStatus().CapEff, capNetAdmin)
}

// SelfCanPromiscuous reports whether the current process can enable
// promiscuous capture mode.
func SelfCanPromiscuous() bool {
	return SelfHasCapNetAdmin()
}

// SelfCapEffHex returns the effective capability bitmap as 16 hex digits.
func SelfCapEffHex() string {
	st := ReadSelfProcStatus()
	return formatCapHex(st.CapEff)
}

// SelfNoNewPrivs reports whether the current process has NoNewPrivs set.
func SelfNoNewPrivs() bool {
	return ReadSelfProcStatus().NoNewPrivs
}

func formatCapHex(v uint64) string {
	const digits = "0123456789abcdef"
	var buf [16]byte
	for i := 15; i >= 0; i-- {
		buf[i] = digits[v&0xf]
		v >>= 4
	}
	return string(buf[:])
}
