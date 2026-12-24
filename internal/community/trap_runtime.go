package community

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	hp "github.com/yaklang/firebreak/internal/honeypot"
)

//go:embed traps/*.yak
var trapFiles embed.FS

type trapReport struct {
	Fields map[string]string `json:"fields,omitempty"`
	Kind   string            `json:"kind"`
	Notes  string            `json:"notes,omitempty"`
}
type trapTrial struct {
	Method  string   `json:"method"`
	Signals []string `json:"signals"`
}
type trapResult struct {
	Code    int          `json:"code"`
	MIME    string       `json:"mime"`
	Reply   string       `json:"reply"`
	Reports []trapReport `json:"reports"`
}

func (t trapResult) sensitive() bool {
	return slices.ContainsFunc(t.Reports, func(r trapReport) bool { return r.Kind == "credential" })
}

var signalNames = map[string]string{"口令字段": "password", "令牌字段": "token", "认证头": "authorization", "账号字段": "account"}

type trapScript struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Suffix      string     `json:"suffix"`
	Source      string     `json:"source,omitempty"`
	Revision    int        `json:"revision"`
	Builtin     bool       `json:"builtin"`
	Preview     trapResult `json:"preview"`
	Supports    []string   `json:"supports"`
	vm          *hp.Runtime
}

var builtinTraps = []trapScript{
	{ID: "docs", Name: "文档服务", Description: "区分文档访问与异常提交", Suffix: "docs"},
	{ID: "api", Name: "接口目录", Description: "识别接口清单读取与认证尝试", Suffix: "openapi.json"},
	{ID: "health", Name: "健康检查", Description: "观察健康探测与组件枚举", Suffix: "health"},
	{ID: "config", Name: "配置中心", Description: "记录配置读取与越权写入尝试", Suffix: "config"},
	{ID: "jobs", Name: "任务队列", Description: "识别任务查询与异常投递", Suffix: "jobs"},
	{ID: "release", Name: "构建清单", Description: "追踪版本查询与制品探测", Suffix: "release.txt"},
}

// Scripts see a method and booleans only. No raw headers, IP, request values,
// origin object, tokens or session objects cross the VM boundary.
func (t trapScript) run(ctx context.Context, method string, signals []string, body bool) (trapResult, error) {
	var zero trapResult
	req := map[string]any{"method": method, "body": body, "sensitive": len(signals) > 0}
	for label, key := range signalNames {
		req[key] = slices.Contains(signals, label)
	}
	dst := hp.NewGuardedWriter(nil, maxReply)
	reports := []trapReport{}
	var invalid bool
	report := func(fields map[string]any) bool {
		r, err := hp.ParseReport(fields)
		if err != nil || len(reports) >= 4 {
			invalid = true
			return false
		}
		reports = append(reports, trapReport{Kind: r.Kind, Notes: r.Notes, Fields: r.Fields})
		return true
	}
	if err := t.vm.Router(ctx, "", req, dst, report, nil); err != nil {
		// Do not read buffers if a timed-out job is still unwinding.
		return zero, errors.New("Yak 执行失败或超时，请检查脚本")
	}
	if invalid {
		return zero, errors.New("每次请求最多上报 4 条线索")
	}
	typ := dst.Header().Get("Content-Type")
	if typ == "" {
		typ = "text/plain; charset=utf-8"
	}
	if typ == "application/json" && len(dst.Body()) > 0 && !json.Valid(dst.Body()) {
		return zero, errors.New("脚本返回了无效 JSON")
	}
	result := trapResult{Code: dst.Status(), MIME: typ, Reports: reports}
	if method != "HEAD" {
		result.Reply = string(dst.Body())
	}
	return result, nil
}

func compileTrap(t trapScript) (trapScript, error) {
	t.vm = nil
	src, err := safeRouter(t.Source)
	if err != nil {
		return t, err
	}
	meta := hp.Meta{Schema: hp.Schema, ID: t.ID, Name: t.Name, Version: fmt.Sprintf("1.0.%d", t.Revision),
		Vulnerability: hp.Vulnerability{Type: "other"},
		Entry:         hp.Entry{Mode: "html-comment", PathScope: "/"},
		Router:        hp.Router{BasePath: "/.well-known/firebreak-decoy", Methods: []string{"GET", "POST", "HEAD"}, Trigger: hp.Trigger{Sources: []string{"path"}, DenyBody: true}},
		Capture:       hp.CaptureConfig{StoreCredentials: "redacted"},
		Runtime:       hp.RuntimeConfig{TimeoutMS: 120},
	}
	meta.Normalize()
	sum := sha256.Sum256([]byte(src))
	pkg := &hp.Package{Meta: meta, ScriptName: "honeypot.yak", Script: []byte(src), Hash: hex.EncodeToString(sum[:])}
	t.vm, err = hp.NewRuntime(pkg, hp.BindingFromMeta(t.ID, pkg.Hash, meta), hp.RuntimeOptions{})
	if err != nil {
		return t, fmt.Errorf("Yak 校验失败 · %.250s", err.Error())
	}
	return t, nil
}
func (t *trapScript) check(ctx context.Context) error {
	t.Supports = []string{}
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "OTHER"} {
		result, err := t.run(ctx, method, nil, method == "POST")
		if err != nil {
			return fmt.Errorf("%s · %w", method, err)
		}
		if method == "GET" {
			t.Preview = result
		}
	}
	for _, label := range []string{"口令字段", "令牌字段", "账号字段", "认证头"} {
		result, err := t.run(ctx, "POST", []string{label}, true)
		if err != nil {
			return fmt.Errorf("%s · %w", label, err)
		}
		if result.sensitive() {
			t.Supports = append(t.Supports, label)
		}
	}
	return nil
}
func (q trapTrial) validate() error {
	if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, q.Method) || len(q.Signals) > len(signalNames) {
		return errors.New("请核对模拟请求")
	}
	for _, v := range q.Signals {
		if signalNames[v] == "" {
			return errors.New("未知线索类别")
		}
	}
	return nil
}
func (q trapTrial) run(ctx context.Context, t trapScript) (trapResult, error) {
	return t.run(ctx, q.Method, q.Signals, slices.Contains([]string{"POST", "PUT", "PATCH"}, q.Method))
}
func loadBuiltin(t trapScript) (trapScript, error) {
	src, err := trapFiles.ReadFile("traps/" + t.ID + ".yak")
	if err != nil {
		return t, err
	}
	t.Source = strings.TrimSpace(string(src))
	t.Builtin = true
	t.Revision = 1
	return compileTrap(t)
}
func closeTraps(all []trapScript) {
	for _, t := range all {
		if t.vm != nil {
			_ = t.vm.Close()
		}
	}
}
func (d *managedDecoys) template(id string) (trapScript, bool) {
	if templates := d.scripts.Load(); templates != nil {
		for _, t := range *templates {
			if id == t.ID {
				return t, true
			}
		}
	}
	return trapScript{}, false
}
