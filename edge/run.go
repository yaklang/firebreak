package edge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/discovery"
	"github.com/yaklang/firebreak/engine"
	"github.com/yaklang/firebreak/gateway"
	"github.com/yaklang/firebreak/internal/uilang"
)

// releaseVersion is set by the tagged CE build. Keep dependency versions from
// Go build info so the actual SecVec module is reported independently.
var releaseVersion string

func DependencyVersion(path string) string {
	if path == "github.com/yaklang/firebreak" && releaseVersion != "" {
		return releaseVersion
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if info.Main.Path == path {
			return info.Main.Version
		}
		for _, d := range info.Deps {
			if d.Path == path {
				return d.Version
			}
		}
	}
	return "unknown"
}

func localToken(dir string) (string, error) {
	path := filepath.Join(dir, "admin.token")
	b, err := os.ReadFile(path)
	if err == nil {
		t := strings.TrimSpace(string(b))
		if len(t) != 64 {
			return "", errors.New("invalid local token file")
		}
		if _, err = hex.DecodeString(t); err != nil {
			return "", errors.New("invalid local token file")
		}
		return t, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	var raw [32]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw[:])
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	if _, err = f.WriteString(token + "\n"); err != nil {
		f.Close()
		return "", err
	}
	return token, f.Close()
}

// Main is shared by the CLI and distributions that embed their own local UI.
func Main(ui http.Handler) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	err := Run(ctx, os.Args[1:], ui, os.Stdout)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func Run(ctx context.Context, args []string, ui http.Handler, out io.Writer) error {
	text := uilang.Process().Text
	flags := flag.NewFlagSet("firebreak", flag.ContinueOnError)
	flags.SetOutput(out)
	dir := flags.String("data", ".data/firebreak", text("本机数据目录", "Local data directory"))
	listen := flags.String("listen", "127.0.0.1:8080", text("业务监听地址", "Traffic listener address"))
	proxy := flags.Bool("local-proxy", false, text("仅接受回环代理覆盖写入的 X-Real-IP", "Trust X-Real-IP only when overwritten by a loopback proxy"))
	admin := flags.String("admin", "127.0.0.1:9080", text("本机管理地址，仅限回环 IP", "Local management address (loopback IP only)"))
	version := flags.Bool("version", false, text("显示版本", "Show version"))
	read := flags.String("read", "", text("读取本机 status 或 events", "Read local status or events"))
	discover := flags.String("discover", "", text("离线解析指定的配置快照目录", "Read a configuration snapshot directory offline"))
	var init contracts.Policy
	flags.StringVar(&init.Site, "site", "", text("首次配置的唯一站点", "Single site for initial setup"))
	flags.StringVar(&init.Mode, "mode", contracts.WAF, text("waf 或 honeypot", "waf or honeypot"))
	flags.StringVar(&init.Origin, "origin", "", text("单站 WAF 上游", "WAF upstream for this site"))
	flags.StringVar(&init.DecoyPath, "decoy-path", "", text("可选的独立诱导路径", "Optional dedicated honeypot path"))
	enforce := flags.Bool("enforce", true, text("新接入 WAF 默认拦截高可信攻击，--enforce=false 只观察", "Block high-confidence attacks on new WAF sites by default. Use --enforce=false to observe only"))
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New(text("不支持额外参数", "Unexpected arguments"))
	}
	if *version {
		fmt.Fprintf(out, "FireBreak %s · SecVec %s\n", DependencyVersion("github.com/yaklang/firebreak"), DependencyVersion("github.com/yaklang/secvec"))
		return nil
	}
	if *discover != "" {
		report, err := discovery.Discover(ctx, discovery.Options{Root: *discover, NoRuntime: true, NoContainers: true, NoServices: true})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(report)
	}
	if *proxy && !local(*listen) {
		return errors.New(text("--local-proxy 需要独立的回环业务监听地址", "--local-proxy requires a separate loopback traffic listener"))
	}
	if !local(*admin) {
		return errors.New(text("管理端仅允许绑定本机回环 IP", "The management address must use a loopback IP."))
	}
	if *read != "" {
		if *read != "status" && *read != "events" {
			return errors.New(text("请选择 status 或 events", "Choose status or events"))
		}
		t, err := os.ReadFile(filepath.Join(*dir, "admin.token"))
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, "GET", "http://"+*admin+"/api/"+*read, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(t)))
		client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return errors.New(resp.Status)
		}
		_, err = io.Copy(out, io.LimitReader(resp.Body, 1<<20))
		return err
	}
	adminLn, err := net.Listen("tcp", *admin)
	if err != nil {
		return err
	}
	defer adminLn.Close()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	console, extended := ui.(Console)
	var inspector *engine.Engine
	if extended {
		inspector, err = engine.NewLocal()
		if err != nil {
			return err
		}
	}
	a, err := OpenWithEngine(*dir, inspector)
	if err != nil {
		return err
	}
	defer a.Close()
	// Defaults only apply during WAF initialization. Explicitly incompatible
	// options still go through the normal validation for standalone decoys.
	if init.Site != "" && init.Mode == contracts.WAF {
		init.Enforce = *enforce
	} else {
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "enforce" {
				init.Enforce = *enforce
			}
		})
	}
	if init.Site != "" {
		init, err = gateway.Normalize(init)
		if err != nil {
			return err
		}
		old := a.Current()
		if old.Site == "" {
			init.Revision = old.Revision
			if err = a.Apply(init); err != nil {
				return err
			}
		} else if init.Site != old.Site {
			return errors.New(text("已绑定其他站点，不能追加第二个网站", "This instance already protects another site. You cannot add a second site."))
		} else {
			fmt.Fprintln(out, text("使用已保存的站点配置，首次配置参数不再覆盖本机策略", "Using the saved site configuration. Initial setup flags no longer override local policy."))
		}
	} else if init.Origin != "" || init.Enforce || init.DecoyPath != "" || init.Mode != contracts.WAF {
		return errors.New(text("首次配置需要 --site", "Initial setup requires --site."))
	}
	token, err := localToken(*dir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if endpoint := os.Getenv("FIREBREAK_MODEL_URL"); endpoint != "" && !extended {
		if err := a.StartPatrol(ctx, endpoint, os.Getenv("FIREBREAK_MODEL"), os.Getenv("FIREBREAK_MODEL_KEY"), 10*time.Minute); err != nil {
			return err
		}
	}
	managementHandler := a.Admin(token, ui)
	if extended {
		handler, closeConsole, err := console.Mount(ctx, LocalContext{App: a, Engine: inspector, Directory: *dir, Business: ln.Addr().String(), Management: adminLn.Addr().String(), Token: token, API: a.Admin(token, nil)})
		if err != nil {
			return err
		}
		if closeConsole != nil {
			defer closeConsole()
		}
		managementHandler = localOnly(handler)
	}
	management := &http.Server{Handler: managementHandler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 125 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	var handler http.Handler = a
	if *proxy {
		handler = localProxy(handler)
	}
	business := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second}
	fmt.Fprintf(out, text("业务 %s · 本机管理 http://%s · 令牌文件 %s\n", "Traffic %s · Local console http://%s · Token file %s\n"), ln.Addr(), adminLn.Addr(), filepath.Join(*dir, "admin.token"))
	done := make(chan error, 2)
	go func() { done <- management.Serve(adminLn) }()
	go func() { done <- business.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err = <-done:
	}
	stop, end := context.WithTimeout(context.Background(), 10*time.Second)
	defer end()
	if management.Shutdown(stop) != nil {
		management.Close()
	}
	if business.Shutdown(stop) != nil {
		business.Close()
	}
	return err
}
