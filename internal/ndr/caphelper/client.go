package caphelper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	brokerDialTimeout = 350 * time.Millisecond
	brokerIODeadline  = 5 * time.Second
	startupTimeout    = 2 * time.Second
	maxStderrBytes    = 8192
	pcapGlobalHeader  = 24
)

// Client talks to the privileged capture helper either via the Unix socket
// broker or via a direct zero-privilege subprocess.
type Client struct {
	SocketPath string
	BinaryPath string
}

// NewClient returns a Client using environment/default resolution.
func NewClient() *Client { return &Client{} }

func (c *Client) socketPath() string {
	if c != nil {
		return SocketPath(c.SocketPath)
	}
	return SocketPath("")
}

func (c *Client) binaryPath() (string, error) {
	if c != nil && strings.TrimSpace(c.BinaryPath) != "" {
		return c.BinaryPath, nil
	}
	return ResolveHelperBinary()
}

// Probe inspects capture capability readiness without ever opening a capture
// handle in the main process.
func (c *Client) Probe(ctx context.Context) ProbeReport {
	if ctx == nil {
		ctx = context.Background()
	}
	base := ProbeReport{
		MainProcessZeroPrivilege: !SelfHasCapNetRaw(),
		ServiceManaged:           strings.TrimSpace(os.Getenv("INVOCATION_ID")) != "",
		NoNewPrivs:               SelfNoNewPrivs(),
	}
	socket := c.socketPath()

	var brokerErr error
	if conn, err := net.DialTimeout("unix", socket, brokerDialTimeout); err == nil {
		_ = conn.SetDeadline(time.Now().Add(brokerIODeadline))
		reqLine, _ := EncodeJSONLine(BrokerRequest{Action: "probe"})
		_, werr := conn.Write(reqLine)
		var rep ProbeReport
		derr := json.NewDecoder(bufio.NewReader(conn)).Decode(&rep)
		_ = conn.Close()
		if werr == nil && derr == nil {
			rep.HelperAvailable = true
			rep.Mode = "broker"
			rep.SocketPath = socket
			rep.MainProcessZeroPrivilege = base.MainProcessZeroPrivilege
			rep.ServiceManaged = base.ServiceManaged
			rep.NoNewPrivs = base.NoNewPrivs
			PopulateSetupHint(&rep)
			return rep
		}
		if werr != nil {
			brokerErr = werr
		} else {
			brokerErr = derr
		}
	}

	bin, err := c.binaryPath()
	if err != nil {
		rep := ProbeReport{
			HelperAvailable:          false,
			Mode:                     "unavailable",
			SocketPath:               socket,
			CanLiveCapture:           false,
			CanPromiscuous:           false,
			EffectiveCapsHex:         SelfCapEffHex(),
			MainProcessZeroPrivilege: base.MainProcessZeroPrivilege,
			ServiceManaged:           base.ServiceManaged,
			NoNewPrivs:               base.NoNewPrivs,
			Error:                    err.Error(),
		}
		if brokerErr != nil {
			rep.Error = strings.TrimSpace(rep.Error + "; broker: " + brokerErr.Error())
		}
		PopulateSetupHint(&rep)
		return rep
	}

	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, bin, "--probe")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		rep := ProbeReport{
			HelperAvailable:          false,
			Mode:                     "subprocess",
			BinaryPath:               bin,
			SocketPath:               socket,
			CanLiveCapture:           false,
			CanPromiscuous:           false,
			EffectiveCapsHex:         SelfCapEffHex(),
			MainProcessZeroPrivilege: base.MainProcessZeroPrivilege,
			ServiceManaged:           base.ServiceManaged,
			NoNewPrivs:               base.NoNewPrivs,
			Error:                    msg,
		}
		PopulateSetupHint(&rep)
		return rep
	}

	var rep ProbeReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		rep = ProbeReport{
			HelperAvailable:          false,
			Mode:                     "subprocess",
			BinaryPath:               bin,
			SocketPath:               socket,
			CanLiveCapture:           false,
			CanPromiscuous:           false,
			EffectiveCapsHex:         SelfCapEffHex(),
			MainProcessZeroPrivilege: base.MainProcessZeroPrivilege,
			ServiceManaged:           base.ServiceManaged,
			NoNewPrivs:               base.NoNewPrivs,
			Error:                    "解析 firebreak-cap --probe 输出失败: " + err.Error(),
		}
		PopulateSetupHint(&rep)
		return rep
	}
	rep.HelperAvailable = true
	rep.Mode = "subprocess"
	rep.BinaryPath = bin
	rep.SocketPath = socket
	rep.MainProcessZeroPrivilege = base.MainProcessZeroPrivilege
	rep.ServiceManaged = base.ServiceManaged
	rep.NoNewPrivs = base.NoNewPrivs
	PopulateSetupHint(&rep)
	return rep
}

// StartCaptureStream opens a live PCAP byte stream from the broker socket if
// reachable, otherwise spawns firebreak-cap --capture directly and waits for
// the initial 24-byte PCAP global header before returning.
func (c *Client) StartCaptureStream(ctx context.Context, req CaptureRequest) (io.ReadCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Interface) == "" {
		return nil, errors.New("未指定实时抓包网卡")
	}
	if req.SnapLen <= 0 {
		req.SnapLen = 65535
	}

	socket := c.socketPath()
	if conn, err := net.DialTimeout("unix", socket, brokerDialTimeout); err == nil {
		return startBrokerCapture(ctx, conn, req)
	}

	bin, err := c.binaryPath()
	if err != nil {
		return nil, err
	}
	args := []string{
		"--capture",
		"--iface", req.Interface,
		"--bpf", req.BPFFilter,
		"--promisc=" + strconv.FormatBool(req.Promiscuous),
		"--snaplen=" + strconv.FormatInt(int64(req.SnapLen), 10),
	}
	return startSubprocessCapture(ctx, bin, args)
}

type brokerStream struct {
	reader *bufio.Reader
	conn   net.Conn
	once   sync.Once
	done   chan struct{}
}

func startBrokerCapture(ctx context.Context, conn net.Conn, req CaptureRequest) (io.ReadCloser, error) {
	_ = conn.SetDeadline(time.Now().Add(brokerIODeadline))
	line, err := EncodeJSONLine(BrokerRequest{
		Action:      "capture",
		Interface:   req.Interface,
		BPFFilter:   req.BPFFilter,
		Promiscuous: req.Promiscuous,
		SnapLen:     req.SnapLen,
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(line); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("向 firebreak-cap broker 发送采集请求失败: %w", err)
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	respLine, err := br.ReadBytes('\n')
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("读取 firebreak-cap broker 握手失败: %w", err)
	}
	var hs BrokerHandshake
	if err := json.Unmarshal(bytes.TrimSpace(respLine), &hs); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("解析 firebreak-cap broker 握手失败: %w", err)
	}
	if !hs.OK {
		_ = conn.Close()
		msg := strings.TrimSpace(hs.Error)
		if msg == "" {
			msg = "broker 拒绝采集请求"
		}
		return nil, errors.New(msg)
	}
	_ = conn.SetDeadline(time.Time{})
	s := &brokerStream{reader: br, conn: conn, done: make(chan struct{})}
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.done:
		}
	}()
	return s, nil
}

func (s *brokerStream) Read(p []byte) (int, error) { return s.reader.Read(p) }

func (s *brokerStream) Close() error {
	var err error
	s.once.Do(func() {
		close(s.done)
		err = s.conn.Close()
	})
	return err
}

type subprocessStream struct {
	reader io.Reader
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	once   sync.Once
	done   chan struct{}
}

func startSubprocessCapture(ctx context.Context, bin string, args []string) (io.ReadCloser, error) {
	cmd := exec.Command(bin, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("创建 firebreak-cap 标准输入管道失败: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("创建 firebreak-cap 标准输出管道失败: %w", err)
	}
	stderr := &limitedBuffer{limit: maxStderrBytes}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("启动 firebreak-cap 失败: %w", err)
	}

	type headerResult struct {
		header [pcapGlobalHeader]byte
		err    error
	}
	headerCh := make(chan headerResult, 1)
	go func() {
		var h [pcapGlobalHeader]byte
		_, err := io.ReadFull(stdout, h[:])
		headerCh <- headerResult{header: h, err: err}
	}()

	timer := time.NewTimer(startupTimeout)
	defer timer.Stop()

	var res headerResult
	var startupErr error
	select {
	case res = <-headerCh:
		if res.err != nil {
			startupErr = res.err
		}
	case <-timer.C:
		startupErr = errors.New("等待 firebreak-cap 输出 PCAP 文件头超时")
	case <-ctx.Done():
		startupErr = ctx.Err()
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
			} else if startupErr != nil {
				detail = startupErr.Error()
			}
		}
		return nil, errors.New(detail)
	}

	s := &subprocessStream{
		reader: io.MultiReader(bytes.NewReader(res.header[:]), stdout),
		cmd:    cmd,
		stdin:  stdin,
		stdout: stdout,
		done:   make(chan struct{}),
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.done:
		}
	}()
	return s, nil
}

func (s *subprocessStream) Read(p []byte) (int, error) {
	n, err := s.reader.Read(p)
	if err != nil && isClosedPipe(err) {
		return n, io.EOF
	}
	return n, err
}

func (s *subprocessStream) Close() error {
	s.once.Do(func() {
		close(s.done)
		if s.stdin != nil {
			_ = s.stdin.Close()
		}
		if s.cmd != nil && s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		if s.cmd != nil {
			_ = s.cmd.Wait()
		}
		if s.stdout != nil {
			_ = s.stdout.Close()
		}
	})
	return nil
}

func isClosedPipe(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, os.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET)
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		b.limit = maxStderrBytes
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
