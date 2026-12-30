package caphelper

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseProcStatusCapabilities(t *testing.T) {
	ports := ParseTCPPortList("9080, 19080, 9080, invalid, 0, 70000")
	if len(ports) != 2 || ports[0] != 9080 || ports[1] != 19080 {
		t.Fatalf("unexpected parsed ports: %+v", ports)
	}
	if got := MergeMandatoryBPF("", 9080); got != "not tcp port 9080" {
		t.Fatalf("unexpected empty-user mandatory BPF: %q", got)
	}
	if got := MergeMandatoryBPF("tcp port 80", 9080, 19080); got != "(tcp port 80) and (not tcp port 9080 and not tcp port 19080)" {
		t.Fatalf("unexpected merged mandatory BPF: %q", got)
	}
	if got := MergeMandatoryBPF("not tcp port 9080", 9080); got != "not tcp port 9080" {
		t.Fatalf("expected duplicate guard deduplication, got %q", got)
	}
	cases := []struct {
		name          string
		text          string
		wantEff       uint64
		wantRaw       bool
		wantAdmin     bool
		wantNoNewPriv bool
	}{
		{
			name:    "zero effective caps",
			text:    "Name:\tfirebreak-ce\nCapEff:\t0000000000000000\nNoNewPrivs:\t0\n",
			wantEff: 0,
		},
		{
			name:    "CAP_NET_RAW only",
			text:    "Name:\tfirebreak-cap\nCapEff:\t0000000000002000\nNoNewPrivs:\t0\n",
			wantEff: 1 << 13,
			wantRaw: true,
		},
		{
			name:          "CAP_NET_RAW and CAP_NET_ADMIN",
			text:          "CapEff:\t0000000000003000\nCapPrm:\t0000000000003000\nNoNewPrivs:\t1\n",
			wantEff:       (1 << 13) | (1 << 12),
			wantRaw:       true,
			wantAdmin:     true,
			wantNoNewPriv: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := ParseProcStatus(tc.text)
			if !st.EffectiveOK {
				t.Fatal("expected EffectiveOK")
			}
			if st.CapEff != tc.wantEff {
				t.Fatalf("CapEff = %#x, want %#x", st.CapEff, tc.wantEff)
			}
			if got := st.CapEff&(1<<capNetRaw) != 0; got != tc.wantRaw {
				t.Fatalf("CAP_NET_RAW parsed=%v, want %v", got, tc.wantRaw)
			}
			if got := st.CapEff&(1<<capNetAdmin) != 0; got != tc.wantAdmin {
				t.Fatalf("CAP_NET_ADMIN parsed=%v, want %v", got, tc.wantAdmin)
			}
			if st.NoNewPrivs != tc.wantNoNewPriv {
				t.Fatalf("NoNewPrivs parsed=%v, want %v", st.NoNewPrivs, tc.wantNoNewPriv)
			}
		})
	}
}

func TestClientBrokerProbeAndHandshakeError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix domain socket test")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "cap.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Probe connection.
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(conn)
		line, _ := br.ReadBytes('\n')
		var req BrokerRequest
		_ = json.Unmarshal(line, &req)
		if req.Action != "probe" {
			t.Errorf("probe request action = %q", req.Action)
		}
		_ = json.NewEncoder(conn).Encode(ProbeReport{
			HelperAvailable:  true,
			Mode:             "broker",
			CanLiveCapture:   true,
			CanPromiscuous:   false,
			EffectiveCapsHex: "0000000000002000",
			Interfaces: []NetworkInterface{
				{Name: "eth0", Addresses: []string{"10.0.0.5"}, Up: true},
			},
		})
		_ = conn.Close()

		// Capture connection with explicit error handshake.
		conn2, err := ln.Accept()
		if err != nil {
			return
		}
		br2 := bufio.NewReader(conn2)
		line2, _ := br2.ReadBytes('\n')
		var req2 BrokerRequest
		_ = json.Unmarshal(line2, &req2)
		if req2.Action != "capture" || req2.Interface != "mgmt0" {
			t.Errorf("capture request = %+v", req2)
		}
		_, _ = conn2.Write([]byte(`{"ok":false,"error":"interface denied by broker policy"}` + "\n"))
		_ = conn2.Close()
	}()

	client := &Client{SocketPath: sock}
	rep := client.Probe(context.Background())
	if rep.Mode != "broker" || !rep.HelperAvailable || !rep.CanLiveCapture {
		t.Fatalf("unexpected broker probe report: %+v", rep)
	}
	if len(rep.Interfaces) != 1 || rep.Interfaces[0].Name != "eth0" {
		t.Fatalf("unexpected broker interfaces: %+v", rep.Interfaces)
	}
	if rep.MainProcessZeroPrivilege != !SelfHasCapNetRaw() {
		t.Fatalf("MainProcessZeroPrivilege not derived from main process: %+v", rep)
	}

	_, err = client.StartCaptureStream(context.Background(), CaptureRequest{Interface: "mgmt0"})
	if err == nil || !strings.Contains(err.Error(), "interface denied by broker policy") {
		t.Fatalf("expected broker denial diagnostic, got %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("broker test server did not finish")
	}
}

func TestFirebreakCapBuildProbeAndBroker(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("linux/unix helper test")
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve test file path")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "../../.."))
	bin := filepath.Join(t.TempDir(), "firebreak-cap")

	build := exec.Command("go", "build", "-mod=readonly", "-o", bin, "./cmd/firebreak-cap")
	build.Dir = root
	build.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=1")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build firebreak-cap: %v\n%s", err, out)
	}

	probeCmd := exec.Command(bin, "--probe")
	out, err := probeCmd.Output()
	if err != nil {
		t.Fatalf("firebreak-cap --probe: %v", err)
	}
	var rep ProbeReport
	if err := json.Unmarshal(out, &rep); err != nil {
		t.Fatalf("parse probe JSON: %v\n%s", err, out)
	}
	if !rep.HelperAvailable || rep.Mode != "subprocess" {
		t.Fatalf("unexpected probe report: %+v", rep)
	}
	if len(rep.EffectiveCapsHex) != 16 {
		t.Fatalf("unexpected effectiveCapsHex: %q", rep.EffectiveCapsHex)
	}
	if rep.SetupHint == "" && !rep.CanLiveCapture {
		t.Fatalf("expected setup hint when live capture unavailable: %+v", rep)
	}

	// Exercise the real Unix socket broker: probe and a denied management iface.
	dir := t.TempDir()
	sock := filepath.Join(dir, "cap.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	broker := exec.CommandContext(ctx, bin, "--broker", "--socket", sock, "--deny-iface", "mgmt0")
	if err := broker.Start(); err != nil {
		t.Fatalf("start broker: %v", err)
	}
	defer func() {
		cancel()
		_ = broker.Wait()
	}()

	client := &Client{SocketPath: sock}
	deadline := time.Now().Add(3 * time.Second)
	var brokerRep ProbeReport
	for time.Now().Before(deadline) {
		brokerRep = client.Probe(context.Background())
		if brokerRep.Mode == "broker" && brokerRep.HelperAvailable {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if brokerRep.Mode != "broker" || !brokerRep.HelperAvailable {
		t.Fatalf("broker did not become reachable: %+v", brokerRep)
	}
	if brokerRep.SocketPath != sock {
		t.Fatalf("broker report socket = %q, want %q", brokerRep.SocketPath, sock)
	}
	_, err = client.StartCaptureStream(context.Background(), CaptureRequest{Interface: "mgmt0", Promiscuous: true, SnapLen: 65535})
	if err == nil || !strings.Contains(err.Error(), "拒绝列表") {
		t.Fatalf("expected broker deny-iface error, got %v", err)
	}
}

func TestDropPrivilegesAndLockReadOnlyAllThreads(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("linux amd64/arm64 seccomp TSYNC test")
	}
	if os.Getenv("FIREBREAK_TEST_SECCOMP_CHILD") == "1" {
		// Ensure multiple OS threads exist before dropping privileges.
		ready := make(chan struct{})
		check := make(chan struct{})
		done := make(chan string, 1)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			close(ready)
			<-check
			if hex := SelfCapEffHex(); hex != "0000000000000000" {
				done <- "bad CapEff on sibling thread: " + hex
				return
			}
			c, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err == nil {
				_ = c.Close()
				done <- "expected socket syscall to be blocked with EPERM on sibling thread"
				return
			}
			done <- "OK"
		}()
		<-ready
		if err := DropPrivilegesAndLockReadOnly(); err != nil {
			os.Stderr.WriteString("drop failed: " + err.Error())
			os.Exit(2)
		}
		close(check)
		res := <-done
		if res != "OK" {
			os.Stderr.WriteString(res)
			os.Exit(3)
		}
		os.Exit(0)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestDropPrivilegesAndLockReadOnlyAllThreads$")
	cmd.Env = append(os.Environ(), "FIREBREAK_TEST_SECCOMP_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("seccomp TSYNC child failed: %v\n%s", err, out)
	}
}
