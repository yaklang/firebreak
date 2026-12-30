// Command firebreak-cap is the minimal, privilege-separated local capture
// helper for FireBreak NDR. It is the only binary that ever opens a live
// AF_PACKET/libpcap handle. It intentionally imports no Shark DPI parsers,
// Suricata, SecVec, MiniREHS, Yaklang, or SQLite dependencies.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gopacket/gopacket/pcapgo"
	"github.com/yaklang/pcap"

	"github.com/yaklang/firebreak/internal/ndr/caphelper"
)

const (
	captureStartupTimeout = 3 * time.Second
	captureStderrBytes    = 8192
)

type options struct {
	probe           bool
	capture         bool
	broker          bool
	iface           string
	bpf             string
	promisc         bool
	snaplen         int
	denyIface       string
	excludeTCPPorts string
	socket          string
	socketMode      uint
}

func main() {
	os.Exit(run())
}

func run() int {
	var opt options
	flag.BoolVar(&opt.probe, "probe", false, "inspect local capture capabilities and interfaces as JSON")
	flag.BoolVar(&opt.capture, "capture", false, "open a live interface and stream a PCAP byte stream to stdout")
	flag.BoolVar(&opt.broker, "broker", false, "serve probe and capture sessions over a Unix domain socket")
	flag.StringVar(&opt.iface, "iface", "", "capture interface name (required for --capture)")
	flag.StringVar(&opt.bpf, "bpf", "", "optional kernel BPF filter expression")
	flag.BoolVar(&opt.promisc, "promisc", true, "enable promiscuous capture when permitted")
	flag.IntVar(&opt.snaplen, "snaplen", 65535, "capture snapshot length")
	flag.StringVar(&opt.denyIface, "deny-iface", os.Getenv(caphelper.EnvDenyInterfaces), "comma-separated management interface names forbidden from capture")
	flag.StringVar(&opt.excludeTCPPorts, "exclude-tcp-ports", os.Getenv(caphelper.EnvExcludeTCPPorts), "comma-separated TCP ports excluded unconditionally in kernel BPF")
	flag.StringVar(&opt.socket, "socket", caphelper.DefaultBrokerSocket, "Unix broker socket path")
	flag.UintVar(&opt.socketMode, "socket-mode", 0660, "Unix broker socket file mode")
	flag.Parse()

	switch {
	case opt.probe:
		rep := localProbe(opt.socket)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	case opt.capture:
		if err := runCapture(opt); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	case opt.broker:
		if err := runBroker(opt); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	default:
		flag.Usage()
		return 2
	}
}

func localProbe(socketPath string) caphelper.ProbeReport {
	canRaw := caphelper.SelfHasCapNetRaw()
	canPromisc := caphelper.SelfCanPromiscuous()
	rep := caphelper.ProbeReport{
		HelperAvailable:          true,
		Mode:                     "subprocess",
		SocketPath:               socketPath,
		CanLiveCapture:           canRaw,
		CanPromiscuous:           canPromisc,
		EffectiveCapsHex:         caphelper.SelfCapEffHex(),
		MainProcessZeroPrivilege: !canRaw,
	}
	if exe, err := os.Executable(); err == nil {
		rep.BinaryPath = exe
	}
	devs, err := pcap.FindAllDevs()
	if err != nil {
		rep.Error = err.Error()
	} else {
		rep.Interfaces = make([]caphelper.NetworkInterface, 0, len(devs))
		for _, d := range devs {
			seen := make(map[string]bool)
			addrs := make([]string, 0, len(d.Addresses))
			isLoop := strings.EqualFold(d.Name, "lo") || strings.EqualFold(d.Name, "lo0")
			for _, a := range d.Addresses {
				if len(a.IP) == 0 {
					continue
				}
				ipStr := a.IP.String()
				if !seen[ipStr] {
					seen[ipStr] = true
					addrs = append(addrs, ipStr)
				}
				if a.IP.IsLoopback() {
					isLoop = true
				}
			}
			rep.Interfaces = append(rep.Interfaces, caphelper.NetworkInterface{
				Name:        d.Name,
				Description: strings.TrimSpace(d.Description),
				Addresses:   addrs,
				Loopback:    isLoop,
				Up:          len(addrs) > 0 || !isLoop,
			})
		}
	}
	caphelper.PopulateSetupHint(&rep)
	return rep
}

func ifaceDenied(iface, denyList string) bool {
	target := strings.TrimSpace(iface)
	if target == "" {
		return false
	}
	for _, part := range strings.Split(denyList, ",") {
		name := strings.TrimSpace(part)
		if name != "" && strings.EqualFold(name, target) {
			return true
		}
	}
	return false
}

func runCapture(opt options) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	iface := strings.TrimSpace(opt.iface)
	if iface == "" {
		return errors.New("--capture 需要 --iface 指定监听网卡")
	}
	if ifaceDenied(iface, opt.denyIface) {
		return fmt.Errorf("监听网卡 %s 位于 --deny-iface 管理接口拒绝列表中", iface)
	}
	snaplen := opt.snaplen
	if snaplen <= 0 {
		snaplen = 65535
	}
	promisc := opt.promisc
	if promisc && !caphelper.SelfCanPromiscuous() {
		promisc = false
	}
	effectiveBPF := caphelper.MergeMandatoryBPF(opt.bpf, caphelper.ParseTCPPortList(opt.excludeTCPPorts)...)

	handle, err := openCaptureHandle(iface, snaplen, promisc, effectiveBPF)
	if err != nil {
		return fmt.Errorf("打开网卡 %s 失败（请检查 CAP_NET_RAW 权限、网卡名称与 BPF 表达式）: %w", iface, err)
	}
	defer handle.Close()

	if err := caphelper.DropPrivilegesAndLockReadOnly(); err != nil {
		return fmt.Errorf("降权并启用只读沙箱失败: %w", err)
	}

	bw := bufio.NewWriterSize(os.Stdout, 64*1024)
	pw := pcapgo.NewWriterNanos(bw)
	if err := pw.WriteFileHeader(uint32(snaplen), handle.LinkType()); err != nil {
		return fmt.Errorf("写入 PCAP 文件头失败: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("刷新 PCAP 文件头失败: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Exit cleanly when the controlling parent closes stdin.
	go func() {
		buf := make([]byte, 256)
		for {
			_, readErr := os.Stdin.Read(buf)
			if readErr != nil {
				cancel()
				return
			}
		}
	}()

	lastFlush := time.Now()
	batch := 0
	flush := func() error {
		if batch == 0 {
			return nil
		}
		if err := bw.Flush(); err != nil {
			return err
		}
		batch = 0
		lastFlush = time.Now()
		return nil
	}

	for ctx.Err() == nil {
		data, ci, readErr := handle.ZeroCopyReadPacketData()
		if readErr != nil {
			if errors.Is(readErr, pcap.NextErrorTimeoutExpired) || readErr == pcap.NextErrorTimeoutExpired {
				if batch > 0 && time.Since(lastFlush) >= 20*time.Millisecond {
					if err := flush(); err != nil {
						if isPipeClosed(err) {
							return nil
						}
						return fmt.Errorf("刷新采集流失败: %w", err)
					}
				}
				continue
			}
			if ctx.Err() != nil {
				break
			}
			if err := flush(); err != nil && !isPipeClosed(err) {
				return err
			}
			return fmt.Errorf("读取网卡 %s 数据包失败: %w", iface, readErr)
		}
		if err := pw.WritePacket(ci, data); err != nil {
			if isPipeClosed(err) {
				return nil
			}
			return fmt.Errorf("写入 PCAP 数据包失败: %w", err)
		}
		batch++
		if batch >= 32 || time.Since(lastFlush) >= 20*time.Millisecond {
			if err := flush(); err != nil {
				if isPipeClosed(err) {
					return nil
				}
				return fmt.Errorf("刷新采集流失败: %w", err)
			}
		}
	}
	if batch > 0 {
		if err := flush(); err != nil && !isPipeClosed(err) {
			return err
		}
	}
	return nil
}

func activateHandle(iface string, snaplen int, promisc bool, bpf string) (*pcap.Handle, error) {
	inactive, err := pcap.NewInactiveHandle(iface)
	if err != nil {
		return nil, err
	}
	defer inactive.CleanUp()
	if err := inactive.SetSnapLen(snaplen); err != nil {
		return nil, err
	}
	if err := inactive.SetPromisc(promisc); err != nil {
		return nil, err
	}
	if err := inactive.SetTimeout(20 * time.Millisecond); err != nil {
		return nil, err
	}
	handle, err := inactive.Activate()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(bpf) != "" {
		if err := handle.SetBPFFilter(bpf); err != nil {
			handle.Close()
			return nil, err
		}
	}
	return handle, nil
}

func openCaptureHandle(iface string, snaplen int, promisc bool, bpf string) (*pcap.Handle, error) {
	handle, err := activateHandle(iface, snaplen, promisc, bpf)
	if err == nil {
		return handle, nil
	}
	if promisc {
		if retry, retryErr := activateHandle(iface, snaplen, false, bpf); retryErr == nil {
			return retry, nil
		}
	}
	return nil, err
}

func isPipeClosed(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, os.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) ||
		strings.Contains(strings.ToLower(err.Error()), "broken pipe") ||
		strings.Contains(strings.ToLower(err.Error()), "closed pipe")
}

func runBroker(opt options) error {
	socketPath := strings.TrimSpace(opt.socket)
	if socketPath == "" {
		socketPath = caphelper.DefaultBrokerSocket
	}
	parent := filepath.Dir(socketPath)
	if err := os.MkdirAll(parent, 0750); err != nil {
		return fmt.Errorf("创建 broker 套接字目录失败: %w", err)
	}
	_ = os.Chmod(parent, 0750)
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("监听 Unix 套接字 %s 失败: %w", socketPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(socketPath)
	}()
	mode := os.FileMode(opt.socketMode)
	if mode == 0 {
		mode = 0660
	}
	if err := os.Chmod(socketPath, mode); err != nil {
		return fmt.Errorf("设置 broker 套接字权限失败: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("接受 broker 连接失败: %w", err)
		}
		go serveBrokerConn(ctx, conn, socketPath, opt.denyIface, opt.excludeTCPPorts)
	}
}

func serveBrokerConn(ctx context.Context, conn net.Conn, socketPath, denyList, excludePorts string) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReaderSize(io.LimitReader(conn, 8192), 8192)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	var req caphelper.BrokerRequest
	if err := json.Unmarshal(bytes.TrimSpace(line), &req); err != nil {
		_ = writeHandshake(conn, caphelper.BrokerHandshake{OK: false, Error: "无效的 broker 请求 JSON: " + err.Error()})
		return
	}

	switch req.Action {
	case "probe":
		rep := localProbe(socketPath)
		rep.Mode = "broker"
		rep.SocketPath = socketPath
		rep.HelperAvailable = true
		if exe, err := os.Executable(); err == nil {
			rep.BinaryPath = exe
		}
		_ = json.NewEncoder(conn).Encode(rep)

	case "capture":
		iface := strings.TrimSpace(req.Interface)
		if iface == "" {
			_ = writeHandshake(conn, caphelper.BrokerHandshake{OK: false, Error: "缺少采集网卡名称"})
			return
		}
		if ifaceDenied(iface, denyList) {
			_ = writeHandshake(conn, caphelper.BrokerHandshake{OK: false, Error: fmt.Sprintf("监听网卡 %s 位于 broker 管理接口拒绝列表中", iface)})
			return
		}
		exe, err := os.Executable()
		if err != nil {
			_ = writeHandshake(conn, caphelper.BrokerHandshake{OK: false, Error: "无法定位 firebreak-cap 自身可执行路径: " + err.Error()})
			return
		}
		child, err := startChildCapture(exe, req, denyList, excludePorts)
		if err != nil {
			_ = writeHandshake(conn, caphelper.BrokerHandshake{OK: false, Error: err.Error()})
			return
		}
		defer child.Close()

		if err := writeHandshake(conn, caphelper.BrokerHandshake{OK: true}); err != nil {
			return
		}
		if _, err := conn.Write(child.header[:]); err != nil {
			return
		}

		connClosed := make(chan struct{})
		go func() {
			var buf [256]byte
			for {
				if _, err := conn.Read(buf[:]); err != nil {
					close(connClosed)
					return
				}
			}
		}()
		copyDone := make(chan struct{})
		go func() {
			_, _ = io.Copy(conn, child.stdout)
			close(copyDone)
		}()
		select {
		case <-connClosed:
			_ = child.Close()
			<-copyDone
		case <-copyDone:
		case <-ctx.Done():
			_ = child.Close()
			<-copyDone
		}

	default:
		_ = writeHandshake(conn, caphelper.BrokerHandshake{OK: false, Error: "不支持的 broker 操作: " + req.Action})
	}
}

func writeHandshake(conn net.Conn, hs caphelper.BrokerHandshake) error {
	line, err := caphelper.EncodeJSONLine(hs)
	if err != nil {
		return err
	}
	_, err = conn.Write(line)
	return err
}

type childCapture struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	header [24]byte
	once   sync.Once
}

func startChildCapture(exe string, req caphelper.BrokerRequest, denyList, excludePorts string) (*childCapture, error) {
	snaplen := int(req.SnapLen)
	if snaplen <= 0 {
		snaplen = 65535
	}
	effectiveBPF := caphelper.MergeMandatoryBPF(req.BPFFilter, caphelper.ParseTCPPortList(excludePorts)...)
	args := []string{
		"--capture",
		"--iface", req.Interface,
		"--bpf", effectiveBPF,
		"--promisc=" + strconv.FormatBool(req.Promiscuous),
		"--snaplen=" + strconv.Itoa(snaplen),
		"--deny-iface", denyList,
		"--exclude-tcp-ports", excludePorts,
	}
	cmd := exec.Command(exe, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("创建子进程标准输入失败: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("创建子进程标准输出失败: %w", err)
	}
	stderr := &limitedBuffer{limit: captureStderrBytes}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("启动 firebreak-cap 采集子进程失败: %w", err)
	}

	type headerResult struct {
		header [24]byte
		err    error
	}
	headerCh := make(chan headerResult, 1)
	go func() {
		var h [24]byte
		_, err := io.ReadFull(stdout, h[:])
		headerCh <- headerResult{header: h, err: err}
	}()

	timer := time.NewTimer(captureStartupTimeout)
	defer timer.Stop()
	var res headerResult
	var startupErr error
	select {
	case res = <-headerCh:
		if res.err != nil {
			startupErr = res.err
		}
	case <-timer.C:
		startupErr = errors.New("等待 firebreak-cap 采集子进程输出 PCAP 文件头超时")
	}
	if startupErr != nil {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		exitErr := cmd.Wait()
		_ = stdout.Close()
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			if exitErr != nil {
				detail = exitErr.Error()
			} else {
				detail = startupErr.Error()
			}
		}
		return nil, errors.New(detail)
	}

	child := &childCapture{
		cmd:    cmd,
		stdin:  stdin,
		stdout: stdout,
		header: res.header,
	}
	return child, nil
}

func (c *childCapture) Close() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() {
		if c.stdin != nil {
			_ = c.stdin.Close()
		}
		if c.cmd != nil && c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
		if c.cmd != nil {
			_ = c.cmd.Wait()
		}
		if c.stdout != nil {
			_ = c.stdout.Close()
		}
	})
	return nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		b.limit = captureStderrBytes
	}
	remain := b.limit - b.buf.Len()
	if remain > 0 {
		if len(p) <= remain {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:remain])
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }
