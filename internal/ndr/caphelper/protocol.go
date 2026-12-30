// Package caphelper contains the shared protocol, capability probe, and Linux
// read-only sandbox used by the privileged firebreak-cap capture helper and by
// the zero-privilege FireBreak main process.
//
// This package deliberately depends only on the Go standard library and
// golang.org/x/sys/unix on Linux so that cmd/firebreak-cap stays tiny and free
// of DPI, ruleset, database, or scripting dependencies.
package caphelper

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// DefaultBrokerSocket is the default Unix domain socket exposed by
	// firebreak-cap --broker. FIREBREAK_CAP_SOCKET overrides it.
	DefaultBrokerSocket = "/run/firebreak-ce/cap.sock"

	EnvBrokerSocket    = "FIREBREAK_CAP_SOCKET"
	EnvHelperBinary    = "FIREBREAK_CAP_BIN"
	EnvDenyInterfaces  = "FIREBREAK_CAP_DENY_IFACE"
	EnvExcludeTCPPorts = "FIREBREAK_CAP_EXCLUDE_TCP_PORTS"
)

// NetworkInterface mirrors a host capture device without exposing libpcap
// types to the zero-privilege main process.
type NetworkInterface struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Addresses   []string `json:"addresses"`
	Loopback    bool     `json:"loopback"`
	Up          bool     `json:"up"`
}

// ProbeReport is the capability and device report returned by both the broker
// and the direct firebreak-cap --probe subprocess.
type ProbeReport struct {
	HelperAvailable          bool               `json:"helperAvailable"`
	Mode                     string             `json:"mode"` // "broker" | "subprocess" | "unavailable"
	BinaryPath               string             `json:"binaryPath,omitempty"`
	SocketPath               string             `json:"socketPath,omitempty"`
	CanLiveCapture           bool               `json:"canLiveCapture"`
	CanPromiscuous           bool               `json:"canPromiscuous"`
	EffectiveCapsHex         string             `json:"effectiveCapsHex,omitempty"`
	MainProcessZeroPrivilege bool               `json:"mainProcessZeroPrivilege"`
	ServiceManaged           bool               `json:"serviceManaged"`
	NoNewPrivs               bool               `json:"noNewPrivs"`
	SetupHint                string             `json:"setupHint,omitempty"`
	Interfaces               []NetworkInterface `json:"interfaces,omitempty"`
	Error                    string             `json:"error,omitempty"`
}

// BrokerRequest is a single newline-delimited JSON request sent to the broker.
type BrokerRequest struct {
	Action      string `json:"action"` // "probe" | "capture"
	Interface   string `json:"interface,omitempty"`
	BPFFilter   string `json:"bpfFilter,omitempty"`
	Promiscuous bool   `json:"promiscuous,omitempty"`
	SnapLen     int32  `json:"snapLen,omitempty"`
}

// BrokerHandshake is the first line returned by the broker for a capture
// request, followed by the raw PCAP byte stream when OK is true.
type BrokerHandshake struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// CaptureRequest describes a live capture stream request.
type CaptureRequest struct {
	Interface   string `json:"interface"`
	BPFFilter   string `json:"bpfFilter,omitempty"`
	Promiscuous bool   `json:"promiscuous,omitempty"`
	SnapLen     int32  `json:"snapLen,omitempty"`
}

// SocketPath resolves the broker socket path from an explicit override, the
// environment, or the compiled default.
func SocketPath(override string) string {
	if s := strings.TrimSpace(override); s != "" {
		return s
	}
	if s := strings.TrimSpace(os.Getenv(EnvBrokerSocket)); s != "" {
		return s
	}
	return DefaultBrokerSocket
}

// ResolveHelperBinary locates the firebreak-cap helper executable.
func ResolveHelperBinary() (string, error) {
	if env := strings.TrimSpace(os.Getenv(EnvHelperBinary)); env != "" {
		if info, err := os.Stat(env); err == nil && !info.IsDir() {
			return env, nil
		}
		return "", fmt.Errorf("环境变量 %s 指向的辅助采集程序不存在: %s", EnvHelperBinary, env)
	}
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), "firebreak-cap")
		if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	candidate := filepath.Join(".", "bin", "firebreak-cap")
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
		if abs, absErr := filepath.Abs(candidate); absErr == nil {
			return abs, nil
		}
		return candidate, nil
	}
	if found, err := exec.LookPath("firebreak-cap"); err == nil {
		return found, nil
	}
	return "", errors.New("未找到 firebreak-cap 辅助采集程序（已检查 FIREBREAK_CAP_BIN、可执行文件同目录、./bin/firebreak-cap 与 PATH）")
}

// PopulateSetupHint fills SetupHint with an actionable Chinese instruction when
// live capture is unavailable.
func PopulateSetupHint(r *ProbeReport) {
	if r == nil {
		return
	}
	if r.CanLiveCapture {
		r.SetupHint = ""
		return
	}
	if r.ServiceManaged || r.NoNewPrivs || SelfNoNewPrivs() {
		r.SetupHint = "sudo systemctl enable --now firebreak-cap.service"
		return
	}
	if r.BinaryPath != "" {
		r.SetupHint = fmt.Sprintf("sudo chmod 0750 %s && sudo setcap cap_net_raw=eip %s", r.BinaryPath, r.BinaryPath)
		return
	}
	r.SetupHint = "make build && sudo chmod 0750 ./bin/firebreak-cap && sudo setcap cap_net_raw=eip ./bin/firebreak-cap"
}

// ParseTCPPortList parses a comma-separated list of valid TCP port numbers.
func ParseTCPPortList(csv string) []uint16 {
	var out []uint16
	seen := make(map[uint16]bool)
	for _, raw := range strings.Split(csv, ",") {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		v, err := strconv.ParseUint(s, 10, 16)
		if err != nil || v == 0 {
			continue
		}
		p := uint16(v)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// MergeMandatoryBPF combines a caller-supplied BPF expression with mandatory
// management-port exclusions enforced directly inside firebreak-cap.
func MergeMandatoryBPF(userBPF string, excludeTCPPorts ...uint16) string {
	var guards []string
	seen := make(map[uint16]bool)
	for _, p := range excludeTCPPorts {
		if p == 0 || seen[p] {
			continue
		}
		seen[p] = true
		guards = append(guards, "not tcp port "+strconv.FormatUint(uint64(p), 10))
	}
	userBPF = strings.TrimSpace(userBPF)
	if len(guards) == 0 {
		return userBPF
	}
	guardExpr := strings.Join(guards, " and ")
	if userBPF == "" {
		return guardExpr
	}
	if strings.Contains(userBPF, guardExpr) {
		return userBPF
	}
	return "(" + userBPF + ") and (" + guardExpr + ")"
}

// EncodeJSONLine returns a newline-terminated JSON encoding of v.
func EncodeJSONLine(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
