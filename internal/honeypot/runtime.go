package honeypot

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
	"text/template"
	"time"

	yak "github.com/yaklang/yaklang/common/yak/antlr4yak"
)

const (
	runtimeLoadTimeout  = 2 * time.Second
	runtimeEntryTimeout = 50 * time.Millisecond
	runtimeQueueDepth   = 64
)

var forbiddenAPIPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b(os|file|http|httpserver|poc|exec|net|db|yakit|risk|mitm|cli|sync|dnslog|facades)\s*\.`),
	regexp.MustCompile(`\bgo\s+`),
	regexp.MustCompile(`\beval\s*\(`),
	regexp.MustCompile(`\b(include|import)\s*[\("\x60]`),
}

// Runtime owns one Yak VM and a serialized worker. Session state lives in the
// shared Store, not in VM globals, so hot reload never loses a live attack.
type Runtime struct {
	binding      Binding
	pkg          *Package
	engine       *yak.Engine
	queue        chan *runtimeJob
	stop         chan struct{}
	done         chan struct{}
	closed       atomic.Bool
	timeout      time.Duration
	entryTimeout time.Duration
}

type runtimeJob struct {
	ctx  context.Context
	fn   string
	args []any
	done chan runtimeResult
}

type runtimeResult struct {
	value any
	err   error
}

type RuntimeOptions struct {
	EntryTimeout time.Duration
	CallTimeout  time.Duration
}

func buildYakEngine(pkg *Package, binding Binding) (engine *yak.Engine, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			engine = nil
			err = fmt.Errorf("蜜罐脚本初始化异常：%v", rec)
		}
	}()
	engine = yak.New()
	engine.SetSandboxMode(true)
	engine.ImportLibs(runtimeLibs())
	engine.SetVars(map[string]any{"sprintf": fmt.Sprintf})
	ctx, cancel := context.WithTimeout(context.Background(), runtimeLoadTimeout)
	defer cancel()
	if pkg.Bytecode {
		if err = engine.SafeExecYakc(ctx, pkg.Script, nil, ""); err != nil {
			return nil, fmt.Errorf("蜜罐脚本字节码加载失败：%w", err)
		}
	} else if err = engine.SafeEvalWithoutCache(ctx, string(pkg.Script)); err != nil {
		return nil, fmt.Errorf("蜜罐脚本编译失败：%w", err)
	}
	for _, name := range []string{binding.Runtime.Entry, binding.Runtime.Router} {
		if _, ok := engine.GetVar(name); !ok {
			return nil, fmt.Errorf("蜜罐脚本缺少函数 %s", name)
		}
	}
	return engine, nil
}

func NewRuntime(pkg *Package, binding Binding, options RuntimeOptions) (*Runtime, error) {
	if pkg == nil {
		return nil, errors.New("蜜罐包为空")
	}
	if err := pkg.Meta.Validate(); len(err) > 0 {
		return nil, err[0]
	}
	if len(binding.Validate()) > 0 {
		return nil, errors.New("蜜罐绑定配置无效")
	}
	if pkg.Hash != binding.PackageSHA256 {
		return nil, errors.New("蜜罐包哈希与绑定不一致")
	}
	if pkg.Meta.ID != binding.PackageID {
		return nil, errors.New("蜜罐包 ID 与绑定不一致")
	}
	if !pkg.Bytecode {
		if err := staticScan(string(pkg.Script)); err != nil {
			return nil, err
		}
	}
	engine, err := buildYakEngine(pkg, binding)
	if err != nil {
		return nil, err
	}
	timeout := options.CallTimeout
	if timeout <= 0 {
		timeout = time.Duration(binding.Runtime.TimeoutMS) * time.Millisecond
	}
	if timeout <= 0 {
		timeout = DefaultTimeoutMS * time.Millisecond
	}
	entryTimeout := options.EntryTimeout
	if entryTimeout <= 0 {
		entryTimeout = runtimeEntryTimeout
	}
	runtime := &Runtime{
		binding: binding, pkg: pkg, engine: engine,
		queue: make(chan *runtimeJob, runtimeQueueDepth), stop: make(chan struct{}), done: make(chan struct{}),
		timeout: timeout, entryTimeout: entryTimeout,
	}
	go runtime.worker()
	return runtime, nil
}

func (r *Runtime) Binding() Binding  { return r.binding }
func (r *Runtime) Package() *Package { return r.pkg }

func (r *Runtime) execJobSafe(job *runtimeJob) (value any, err error, panicked bool) {
	defer func() {
		if rec := recover(); rec != nil {
			value = nil
			panicked = true
			err = fmt.Errorf("蜜罐脚本执行异常：%v", rec)
		}
	}()
	if r.engine == nil {
		return nil, errors.New("蜜罐 Yak 引擎暂不可用"), false
	}
	value, err = r.engine.SafeCallYakFunction(job.ctx, job.fn, job.args)
	return value, err, false
}

func (r *Runtime) worker() {
	defer close(r.done)
	var lastRebuild time.Time
	for {
		select {
		case <-r.stop:
			return
		case job := <-r.queue:
			if job == nil {
				continue
			}
			// Skip already expired jobs before spending Yak VM CPU.
			if job.ctx.Err() != nil {
				continue
			}
			value, err, panicked := r.execJobSafe(job)
			if panicked {
				// Rebuild a clean Yak VM after a panic so corrupted frame state
				// cannot cascade, while rate-limiting rebuilds under panic loops.
				if time.Since(lastRebuild) >= 5*time.Second {
					lastRebuild = time.Now()
					if rebuilt, rebuildErr := buildYakEngine(r.pkg, r.binding); rebuildErr == nil {
						r.engine = rebuilt
					}
				}
			}
			select {
			case job.done <- runtimeResult{value: value, err: err}:
			case <-job.ctx.Done():
			}
		}
	}
}

func (r *Runtime) call(ctx context.Context, fn string, args []any, timeout time.Duration) (any, error) {
	if r.closed.Load() {
		return nil, errors.New("蜜罐 runtime 已关闭")
	}
	if timeout <= 0 {
		timeout = r.timeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	job := &runtimeJob{ctx: callCtx, fn: fn, args: args, done: make(chan runtimeResult, 1)}
	select {
	case r.queue <- job:
	case <-callCtx.Done():
		return nil, callCtx.Err()
	case <-r.stop:
		return nil, errors.New("蜜罐 runtime 已关闭")
	}
	select {
	case result := <-job.done:
		return result.value, result.err
	case <-callCtx.Done():
		return nil, callCtx.Err()
	}
}

// Entry executes honeypotEntry and validates that its content contains the
// per-IP token and matches the placement mode declared in meta.json.
func (r *Runtime) Entry(ctx context.Context, token string, entryCtx *EntryContext) (string, error) {
	value, err := r.call(ctx, r.binding.Runtime.Entry, []any{token, entryCtx}, r.entryTimeout)
	if err != nil {
		return "", err
	}
	content, ok := value.(string)
	if !ok {
		return "", errors.New("honeypotEntry 必须返回 string")
	}
	if r.binding.Runtime.RequiresTokenInEntry() && !strings.Contains(content, token) && !strings.Contains(content, entryCtx.TokenURL()) {
		return "", errors.New("honeypotEntry 返回内容没有 token")
	}
	switch r.binding.Entry.Mode {
	case "html-comment":
		if len(content) > 4<<10 || strings.Contains(content, "--") || strings.ContainsAny(content, "\r\n\x00") || strings.Contains(content, "-->") {
			return "", errors.New("HTML 注释内容非法或超过 4 KiB")
		}
	case "header":
		if len(content) > 1024 || strings.ContainsAny(content, "\r\n\x00") {
			return "", errors.New("Header 内容非法或超过 1024 字节")
		}
		if strings.EqualFold(r.binding.Entry.HeaderName, "Link") && !ValidSitePath(content) {
			return "", errors.New("Link 入口必须是同站绝对路径")
		}
	default:
		return "", errors.New("未知的入口模式")
	}
	return content, nil
}

// Router executes honeypotRouter. The guarded writer buffers the response;
// nothing is sent until the caller calls Flush.
func (r *Runtime) Router(ctx context.Context, token string, req map[string]any, writer *GuardedWriter, report func(map[string]any) bool, routerCtx *RouterContext) error {
	_, err := r.call(ctx, r.binding.Runtime.Router, []any{token, req, writer, report, routerCtx}, r.timeout)
	return err
}

func (r *Runtime) Close() error {
	if !r.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(r.stop)
	select {
	case <-r.done:
	case <-time.After(30 * time.Second):
		return errors.New("蜜罐 runtime 关闭超时")
	}
	return nil
}

func staticScan(script string) error {
	cleaned := stripComments(script)
	for _, pattern := range forbiddenAPIPatterns {
		if match := pattern.FindString(cleaned); match != "" {
			return fmt.Errorf("蜜罐脚本使用了禁用能力 %q；只能做纯渲染", strings.TrimSpace(match))
		}
	}
	return nil
}

func stripComments(script string) string {
	var out strings.Builder
	for index := 0; index < len(script); {
		if strings.HasPrefix(script[index:], "//") {
			if end := strings.IndexByte(script[index:], '\n'); end >= 0 {
				index += end
				continue
			}
			break
		}
		if strings.HasPrefix(script[index:], "/*") {
			if end := strings.Index(script[index+2:], "*/"); end >= 0 {
				index += end + 4
				continue
			}
			break
		}
		out.WriteByte(script[index])
		index++
	}
	return out.String()
}

func runtimeLibs() map[string]any {
	return map[string]any{
		"str": map[string]any{
			"Contains":       strings.Contains,
			"HasPrefix":      strings.HasPrefix,
			"HasSuffix":      strings.HasSuffix,
			"Split":          strings.Split,
			"Join":           strings.Join,
			"ReplaceAll":     strings.ReplaceAll,
			"TrimSpace":      strings.TrimSpace,
			"TrimPrefix":     strings.TrimPrefix,
			"TrimSuffix":     strings.TrimSuffix,
			"ToLower":        strings.ToLower,
			"ToUpper":        strings.ToUpper,
			"RenderTemplate": renderTemplate,
		},
		"codec": map[string]any{
			"EncodeBase64":    func(value any) string { return base64.StdEncoding.EncodeToString(toBytes(value)) },
			"DecodeBase64":    func(value string) string { data, _ := base64.StdEncoding.DecodeString(value); return string(data) },
			"EncodeBase64Url": func(value any) string { return base64.RawURLEncoding.EncodeToString(toBytes(value)) },
			"Md5":             func(value any) string { sum := md5.Sum(toBytes(value)); return hex.EncodeToString(sum[:]) },
			"Sha256":          func(value any) string { sum := sha256.Sum256(toBytes(value)); return hex.EncodeToString(sum[:]) },
			"HmacSha256": func(key, value any) string {
				mac := hmac.New(sha256.New, toBytes(key))
				_, _ = mac.Write(toBytes(value))
				return base64.StdEncoding.EncodeToString(mac.Sum(nil))
			},
			"EncodeToHex": func(value any) string { return hex.EncodeToString(toBytes(value)) },
		},
		"json": map[string]any{
			"Loads": func(value string) any {
				var out any
				_ = json.Unmarshal([]byte(value), &out)
				return out
			},
			"Dumps": func(value any) string {
				data, _ := json.Marshal(value)
				return string(data)
			},
		},
		"time": map[string]any{
			"Now":  func() int64 { return time.Now().UTC().Unix() },
			"Unix": func() int64 { return time.Now().UTC().Unix() },
			"Format": func(layout string, unix int64) string {
				if layout == "" {
					layout = "2006-01-02 15:04:05"
				}
				return time.Unix(unix, 0).UTC().Format(layout)
			},
		},
	}
}

func renderTemplate(tpl string, data any) string {
	if len(tpl) > 64<<10 {
		return ""
	}
	tmpl, err := template.New("decoy").Option("missingkey=zero").Parse(tpl)
	if err != nil {
		return ""
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, data); err != nil {
		return ""
	}
	if out.Len() > 1<<20 {
		return ""
	}
	return out.String()
}

func toBytes(value any) []byte {
	switch typed := value.(type) {
	case nil:
		return nil
	case []byte:
		return typed
	case string:
		return []byte(typed)
	default:
		return []byte(fmt.Sprint(typed))
	}
}
