package honeypot

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	Schema = "firebreak.honeypot.v1"

	DefaultTokenPrefix       = "dev.stage-commit-"
	DefaultTokenLength       = 8
	DefaultTokenSuffixLength = 4
	DefaultTokenTTLSeconds   = 1800
	DefaultMaxSessions       = 4096
	DefaultMergeLimit        = 20
	DefaultTimeoutMS         = 200
	DefaultEntryTimeoutMS    = 50
	DefaultBodyPrefixBytes   = 2048
	DefaultRetentionDays     = 7
	DefaultMaxRequestBytes   = 8192
	DefaultMaxResponseBytes  = 2 << 20
	DefaultMaxAssetBytes     = 4 << 20
	DefaultMaxSessionBytes   = 4096
)

var (
	honeypotIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	honeypotVerPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,39}$`)

	validMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"}
)

// Meta is the fixed-filesystem meta.json. It is the authoritative source for
// where the entry is injected, how the router is triggered and how tokens are
// bound. The Yak script only returns entry content and handles router requests.
type Meta struct {
	Schema        string        `json:"schema"`
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	Version       string        `json:"version"`
	Description   string        `json:"description"`
	Author        string        `json:"author"`
	Vulnerability Vulnerability `json:"vulnerability"`
	Entry         Entry         `json:"entry"`
	Router        Router        `json:"router"`
	Runtime       RuntimeConfig `json:"runtime"`
	Capture       CaptureConfig `json:"capture"`
	Limits        Limits        `json:"limits"`
	RetentionDays int           `json:"retentionDays"`
	Assets        []string      `json:"assets"`
	Decoys        []DecoyRoute  `json:"decoys,omitempty"`
	VPN           *VPNConfig    `json:"vpn,omitempty"`
	Tests         []TestCase    `json:"tests"`
}

// VPNConfig declares an isolated user-space SDN virtual intranet backed by
// yaklang common/vpn (WireGuard + OpenVPN) managed safely by the Edge host.
type VPNConfig struct {
	Enabled     bool      `json:"enabled"`
	NetworkName string    `json:"networkName"`
	Subnet      string    `json:"subnet"`
	Protocols   []string  `json:"protocols,omitempty"` // wireguard | openvpn
	Nodes       []VPNNode `json:"nodes"`
}

type VPNNode struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Address  string       `json:"address"`
	Services []VPNService `json:"services"`
}

type VPNService struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // http | ssh-banner | redis-resp | mysql-greeting | tcp-banner
	Banner   string `json:"banner,omitempty"`
}

// DecoyRoute declares an in-package decoy path directly served by the package's
// router (for example /.env, /llms.txt, or /.well-known/mcp.json) without an
// upfront token in the URL or header.
type DecoyRoute struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Path           string   `json:"path"`
	Match          string   `json:"match,omitempty"`          // exact | prefix
	Methods        []string `json:"methods,omitempty"`        // default: ["GET", "HEAD"]
	DefaultEnabled *bool    `json:"defaultEnabled,omitempty"` // default: true
	// EntryOnly marks a public discovery/index path (such as /robots.txt,
	// /llms.txt, /AGENTS.md, /.cursorrules, /.well-known/mcp.json) as a pure
	// bait-dropper surface. Edge serves the rendered lure containing unique
	// tokenized URLs and records only a non-alarming token_issued event without
	// emitting trap hits/downloads or triggering shield linkage punishment.
	EntryOnly bool `json:"entryOnly,omitempty"`
}

// PublicEntrySurfacePaths lists standard public discovery/index paths routinely
// fetched by search engine crawlers and link previewers. Direct requests to
// these paths without an issued honeypot token act purely as bait-dropper
// surfaces (token_issued) rather than confirmed honeypot trap hits.
var PublicEntrySurfacePaths = []string{
	"/robots.txt",
	"/llms.txt",
	"/llm.txt",
	"/agents.md",
	"/.cursorrules",
	"/.well-known/mcp.json",
	"/.well-known/agent-preflight.json",
	"/.well-known/ai-plugin.json",
	"/.well-known/security.txt",
	"/sitemap.xml",
	"/humans.txt",
}

// IsPublicEntrySurfacePath reports whether rawPath is a standard public
// discovery/index path that must be treated as a bait-dropper surface when
// accessed directly without an issued honeypot token.
func IsPublicEntrySurfacePath(rawPath string) bool {
	p := strings.TrimSpace(rawPath)
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		p = p[:idx]
	}
	p = strings.ToLower(p)
	if p == "" {
		return false
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return slices.Contains(PublicEntrySurfacePaths, p)
}

// IsPublicEntryOnlyEventData reports whether a persisted/received honeypot
// event represents a direct fetch of a public bait-dropper entry surface
// (/robots.txt, /llms.txt, /AGENTS.md, /.well-known/mcp.json, etc.) without a
// tokenized path or token header. Such events must be treated as passive
// token_issued telemetry rather than confirmed honeypot trap hits.
func IsPublicEntryOnlyEventData(kind, rawPath string, fields map[string]string) bool {
	if strings.EqualFold(strings.TrimSpace(kind), "token_issued") {
		return true
	}
	if fields != nil {
		if strings.EqualFold(strings.TrimSpace(fields["entry_only"]), "true") {
			return true
		}
		src := strings.ToLower(strings.TrimSpace(fields["source"]))
		if src == "path" || src == "header" {
			return false
		}
	}
	return IsPublicEntrySurfacePath(rawPath)
}

// PublicEntryOnlyEventSQL returns a PostgreSQL boolean expression evaluating to
// true when the honeypot_events row (with optional table alias such as "e")
// represents a legacy or current public bait-dropper entry fetch rather than a
// confirmed tokenized trap hit.
func PublicEntryOnlyEventSQL(alias string) string {
	col := "data"
	if alias = strings.TrimSpace(alias); alias != "" {
		col = alias + ".data"
	}
	return publicEntrySQL(col+"->>'path'", "coalesce("+col+"->'fields'->>'entry_only', '') = 'true'", "coalesce("+col+"->'fields'->>'source', '') NOT IN ('path', 'header')")
}

// PublicEntryOnlyFactSQL uses the compact projection, retaining the same
// path list for historical and newly ingested events.
func PublicEntryOnlyFactSQL(alias string) string {
	if alias != "" {
		alias += "."
	}
	return publicEntrySQL(alias+"path", alias+"entry_only", "NOT "+alias+"direct")
}

func publicEntrySQL(path, entry, indirect string) string {
	quoted := make([]string, len(PublicEntrySurfacePaths))
	for i, p := range PublicEntrySurfacePaths {
		quoted[i] = "'" + p + "'"
	}
	return "(" + entry + " OR (" + indirect + " AND " +
		"rtrim(lower(split_part(coalesce(" + path + ", ''), '?', 1)), '/') IN (" +
		strings.Join(quoted, ", ") + ")))"
}

// BindingConfig customizes how a bound honeypot package behaves on a site
// without rebuilding or re-uploading the signed ZIP archive.
type BindingConfig struct {
	EntryEnabled         *bool        `json:"entryEnabled,omitempty"`
	EntryMode            string       `json:"entryMode,omitempty"` // "" | "html-comment" | "header"
	DisabledDecoys       []string     `json:"disabledDecoys,omitempty"`
	CustomDecoys         []DecoyRoute `json:"customDecoys,omitempty"`
	VPNEnabled           *bool        `json:"vpnEnabled,omitempty"`
	VPNWireGuardEndpoint string       `json:"vpnWireGuardEndpoint,omitempty"`
	VPNOpenVPNEndpoint   string       `json:"vpnOpenVpnEndpoint,omitempty"`
}

type Vulnerability struct {
	Type       string   `json:"type"`
	CWE        []string `json:"cwe,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Severity   string   `json:"severity,omitempty"`
	References []string `json:"references,omitempty"`
}

type Entry struct {
	Mode         string   `json:"mode"`       // header | html-comment
	HeaderName   string   `json:"headerName"` // header mode: any legal header except the deny list
	PathScope    string   `json:"pathScope"`
	Match        string   `json:"match"` // exact | prefix
	InjectOn     string   `json:"injectOn"`
	ExcludePaths []string `json:"excludePaths,omitempty"`
}

type Router struct {
	BasePath string      `json:"basePath"`
	Methods  []string    `json:"methods"`
	Trigger  Trigger     `json:"trigger"`
	Token    TokenPolicy `json:"token"`
}

type Trigger struct {
	Sources        []string        `json:"sources"` // path | header; body is never allowed
	HeaderTriggers []HeaderTrigger `json:"headerTriggers,omitempty"`
	HeaderNames    []string        `json:"headerNames,omitempty"`
	HeaderExtract  string          `json:"headerExtract,omitempty"`
	HeaderPattern  string          `json:"headerPattern,omitempty"`
	DenyBody       bool            `json:"denyBody"`
}

type HeaderTrigger struct {
	Name    string `json:"name"`
	Extract string `json:"extract"`
	Pattern string `json:"pattern,omitempty"`
}

type TokenPolicy struct {
	Binding     string `json:"binding"` // ip
	TTLSeconds  int    `json:"ttlSeconds"`
	MaxSessions int    `json:"maxSessions"`
	CrossIP     string `json:"crossIP"`    // link-session only; requests are never rejected
	MergeLimit  int    `json:"mergeLimit"` // 1-100, default 20
	// Prefix/length make the token look like a leaked artifact, for example
	// dev.stage-commit-a1b2c3d4. The short suffix is bound to the build commit,
	// session and IP; the Edge keeps the token -> session mapping.
	Prefix       string `json:"prefix,omitempty"`
	Length       int    `json:"length,omitempty"`
	SuffixLength int    `json:"suffixLength,omitempty"`
}

type RuntimeConfig struct {
	Engine              string `json:"engine"` // yak
	Entry               string `json:"entry"`  // honeypotEntry
	Router              string `json:"router"` // honeypotRouter
	TimeoutMS           int    `json:"timeoutMs"`
	Pool                int    `json:"pool"`
	RequireTokenInEntry *bool  `json:"requireTokenInEntry,omitempty"`
}

func (r RuntimeConfig) RequiresTokenInEntry() bool {
	return r.RequireTokenInEntry == nil || *r.RequireTokenInEntry
}

type CaptureConfig struct {
	BodyPrefixBytes  int      `json:"bodyPrefixBytes"`
	Headers          []string `json:"headers"`
	SecretFields     []string `json:"secretFields"`
	StoreCredentials string   `json:"storeCredentials"` // encrypted | redacted
}

type Limits struct {
	MaxRequestBytes  int `json:"maxRequestBytes"`
	MaxResponseBytes int `json:"maxResponseBytes"`
	MaxAssetBytes    int `json:"maxAssetBytes"`
	MaxSessionBytes  int `json:"maxSessionBytes"`
}

type TestCase struct {
	Name    string          `json:"name"`
	Request TestRequest     `json:"request"`
	Expect  TestExpectation `json:"expect"`
}

type TestRequest struct {
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	TokenSource string            `json:"tokenSource,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body,omitempty"`
	IP          string            `json:"ip,omitempty"`
}

type TestExpectation struct {
	Status        int    `json:"status,omitempty"`
	BodyContains  string `json:"bodyContains,omitempty"`
	Reports       int    `json:"reports,omitempty"`
	ReportKind    string `json:"reportKind,omitempty"`
	Triggered     *bool  `json:"triggered,omitempty"`
	SameSession   *bool  `json:"sameSession,omitempty"`
	CrossIP       *bool  `json:"crossIP,omitempty"`
	MergeOverflow *bool  `json:"mergeOverflow,omitempty"`
}

// Binding is the small routing object carried in gateway.Routing. The package
// bytes live on disk and are loaded by Registry; routing only pins the package
// hash and the mechanism metadata needed to validate conflicts before loading.
type Binding struct {
	ID            string         `json:"id"`
	Enabled       bool           `json:"enabled"`
	PackageID     string         `json:"packageId"`
	PackageSHA256 string         `json:"packageSha256"`
	Entry         Entry          `json:"entry"`
	Router        Router         `json:"router"`
	Runtime       RuntimeConfig  `json:"runtime"`
	Decoys        []DecoyRoute   `json:"decoys,omitempty"`
	VPN           *VPNConfig     `json:"vpn,omitempty"`
	Config        *BindingConfig `json:"config,omitempty"`
}

func BindingFromMeta(id, hash string, meta Meta) Binding {
	return Binding{
		ID:            id,
		Enabled:       true,
		PackageID:     meta.ID,
		PackageSHA256: hash,
		Entry:         meta.Entry,
		Router:        meta.Router,
		Runtime:       meta.Runtime,
		Decoys:        append([]DecoyRoute(nil), meta.Decoys...),
		VPN:           cloneVPNConfig(meta.VPN),
	}
}

func normalizeDecoyRoutes(routes []DecoyRoute) []DecoyRoute {
	if len(routes) == 0 {
		return nil
	}
	out := make([]DecoyRoute, len(routes))
	for i, d := range routes {
		d.ID = strings.TrimSpace(d.ID)
		d.Name = strings.TrimSpace(d.Name)
		d.Path = strings.TrimSpace(d.Path)
		if d.Match == "" {
			d.Match = "exact"
		}
		if len(d.Methods) == 0 {
			d.Methods = []string{"GET", "HEAD"}
		} else {
			methods := make([]string, len(d.Methods))
			for j, method := range d.Methods {
				methods[j] = strings.ToUpper(strings.TrimSpace(method))
			}
			d.Methods = methods
		}
		if IsPublicEntrySurfacePath(d.Path) {
			d.EntryOnly = true
		}
		out[i] = d
	}
	return out
}

func normalizeBindingConfig(cfg *BindingConfig) *BindingConfig {
	if cfg == nil {
		return nil
	}
	copyCfg := *cfg
	copyCfg.EntryMode = strings.TrimSpace(copyCfg.EntryMode)
	copyCfg.VPNWireGuardEndpoint = strings.TrimSpace(copyCfg.VPNWireGuardEndpoint)
	copyCfg.VPNOpenVPNEndpoint = strings.TrimSpace(copyCfg.VPNOpenVPNEndpoint)
	if len(copyCfg.DisabledDecoys) == 0 {
		copyCfg.DisabledDecoys = nil
	} else {
		disabled := make([]string, len(copyCfg.DisabledDecoys))
		for i, id := range copyCfg.DisabledDecoys {
			disabled[i] = strings.TrimSpace(id)
		}
		copyCfg.DisabledDecoys = disabled
	}
	copyCfg.CustomDecoys = normalizeDecoyRoutes(copyCfg.CustomDecoys)
	return &copyCfg
}

func cloneVPNConfig(cfg *VPNConfig) *VPNConfig {
	if cfg == nil {
		return nil
	}
	copyCfg := *cfg
	copyCfg.Protocols = append([]string(nil), cfg.Protocols...)
	if len(cfg.Nodes) > 0 {
		copyCfg.Nodes = make([]VPNNode, len(cfg.Nodes))
		for i, node := range cfg.Nodes {
			nodeCopy := node
			nodeCopy.Services = append([]VPNService(nil), node.Services...)
			copyCfg.Nodes[i] = nodeCopy
		}
	}
	return &copyCfg
}

func normalizeVPNConfig(cfg *VPNConfig) *VPNConfig {
	if cfg == nil {
		return nil
	}
	copyCfg := cloneVPNConfig(cfg)
	copyCfg.NetworkName = strings.TrimSpace(copyCfg.NetworkName)
	copyCfg.Subnet = strings.TrimSpace(copyCfg.Subnet)
	if len(copyCfg.Protocols) == 0 && copyCfg.Enabled {
		copyCfg.Protocols = []string{"wireguard", "openvpn"}
	} else {
		protos := make([]string, 0, len(copyCfg.Protocols))
		for _, p := range copyCfg.Protocols {
			if clean := strings.ToLower(strings.TrimSpace(p)); clean != "" && !slices.Contains(protos, clean) {
				protos = append(protos, clean)
			}
		}
		copyCfg.Protocols = protos
	}
	for i := range copyCfg.Nodes {
		copyCfg.Nodes[i].ID = strings.TrimSpace(copyCfg.Nodes[i].ID)
		copyCfg.Nodes[i].Name = strings.TrimSpace(copyCfg.Nodes[i].Name)
		copyCfg.Nodes[i].Address = strings.TrimSpace(copyCfg.Nodes[i].Address)
		for j := range copyCfg.Nodes[i].Services {
			copyCfg.Nodes[i].Services[j].Protocol = strings.ToLower(strings.TrimSpace(copyCfg.Nodes[i].Services[j].Protocol))
		}
	}
	return copyCfg
}

// Normalized returns a copy with meta defaults applied. Routing bindings from
// Core are normally already normalized, but local/manual bindings may omit
// defaults such as mergeLimit or injectOn.
func (b Binding) Normalized() Binding {
	b.PackageSHA256 = strings.ToLower(strings.TrimSpace(b.PackageSHA256))
	m := Meta{Entry: b.Entry, Router: b.Router, Runtime: b.Runtime, Decoys: b.Decoys, VPN: b.VPN}
	m.Normalize()
	b.Entry, b.Router, b.Runtime, b.Decoys, b.VPN = m.Entry, m.Router, m.Runtime, m.Decoys, m.VPN
	b.Config = normalizeBindingConfig(b.Config)
	return b
}

func (b Binding) Validate() []Issue {
	b = b.Normalized()
	m := Meta{Entry: b.Entry, Router: b.Router, Runtime: b.Runtime, Decoys: b.Decoys, VPN: b.VPN}
	var out []Issue
	out = append(out, validateEntry(m.Entry)...)
	out = append(out, validateRouter(m.Router)...)
	out = append(out, validateRuntime(m.Runtime)...)
	out = append(out, validateDecoys("decoys", b.Decoys)...)
	out = append(out, validateVPNConfig(b.VPN)...)
	out = append(out, validateBindingConfig(b.Config)...)
	if strings.TrimSpace(b.ID) == "" || len(b.ID) > 64 {
		out = append(out, issue("FBH002", "binding.id", "规则标识需要 1–64 个字符"))
	}
	if strings.TrimSpace(b.PackageID) == "" {
		out = append(out, issue("FBH002", "binding.packageId", "缺少蜜罐包标识"))
	}
	if len(b.PackageSHA256) != 64 {
		out = append(out, issue("FBH002", "binding.packageSha256", "包哈希必须是 64 位十六进制"))
	} else if _, err := hex.DecodeString(b.PackageSHA256); err != nil {
		out = append(out, issue("FBH002", "binding.packageSha256", "包哈希必须是 64 位十六进制"))
	}
	return out
}

// ParseMeta decodes a strict meta.json. Unknown fields are rejected so a typo
// in a security-relevant mechanism cannot silently fall back to a default.
func ParseMeta(data []byte) (Meta, error) {
	var meta Meta
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&meta); err != nil {
		return meta, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return meta, errors.New("meta.json 必须恰好包含一个 JSON 对象")
	}
	meta.Normalize()
	return meta, nil
}

func (m *Meta) Normalize() {
	if m.Entry.InjectOn == "" {
		m.Entry.InjectOn = "html"
	}
	if m.Entry.Match == "" {
		m.Entry.Match = "prefix"
	}
	if len(m.Entry.ExcludePaths) == 0 {
		m.Entry.ExcludePaths = nil
	}
	if m.Router.Trigger.HeaderExtract == "" {
		m.Router.Trigger.HeaderExtract = "auto"
	}
	if len(m.Router.Trigger.HeaderTriggers) == 0 {
		m.Router.Trigger.HeaderTriggers = nil
	}
	if len(m.Router.Trigger.HeaderNames) == 0 {
		m.Router.Trigger.HeaderNames = nil
	}
	if m.Router.Token.Binding == "" {
		m.Router.Token.Binding = "ip"
	}
	if m.Router.Token.TTLSeconds == 0 {
		m.Router.Token.TTLSeconds = DefaultTokenTTLSeconds
	}
	if m.Router.Token.MaxSessions == 0 {
		m.Router.Token.MaxSessions = DefaultMaxSessions
	}
	if m.Router.Token.CrossIP == "" {
		m.Router.Token.CrossIP = "link-session"
	}
	if m.Router.Token.MergeLimit == 0 {
		m.Router.Token.MergeLimit = DefaultMergeLimit
	}
	if m.Router.Token.Prefix == "" {
		m.Router.Token.Prefix = DefaultTokenPrefix
	}
	if m.Router.Token.Length == 0 {
		m.Router.Token.Length = DefaultTokenLength
	}
	if m.Router.Token.SuffixLength == 0 {
		m.Router.Token.SuffixLength = DefaultTokenSuffixLength
	}
	if m.Runtime.Engine == "" {
		m.Runtime.Engine = "yak"
	}
	if m.Runtime.Entry == "" {
		m.Runtime.Entry = "honeypotEntry"
	}
	if m.Runtime.Router == "" {
		m.Runtime.Router = "honeypotRouter"
	}
	if m.Runtime.TimeoutMS == 0 {
		m.Runtime.TimeoutMS = DefaultTimeoutMS
	}
	if m.Runtime.Pool == 0 {
		m.Runtime.Pool = 1
	}
	if m.Runtime.RequireTokenInEntry != nil && *m.Runtime.RequireTokenInEntry {
		m.Runtime.RequireTokenInEntry = nil
	}
	if m.Capture.BodyPrefixBytes == 0 {
		m.Capture.BodyPrefixBytes = DefaultBodyPrefixBytes
	}
	if m.Capture.StoreCredentials == "" {
		m.Capture.StoreCredentials = "encrypted"
	}
	if m.Limits.MaxRequestBytes == 0 {
		m.Limits.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if m.Limits.MaxResponseBytes == 0 {
		m.Limits.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if m.Limits.MaxAssetBytes == 0 {
		m.Limits.MaxAssetBytes = DefaultMaxAssetBytes
	}
	if m.Limits.MaxSessionBytes == 0 {
		m.Limits.MaxSessionBytes = DefaultMaxSessionBytes
	}
	if m.RetentionDays == 0 {
		m.RetentionDays = DefaultRetentionDays
	}
	m.Decoys = normalizeDecoyRoutes(m.Decoys)
	m.VPN = normalizeVPNConfig(m.VPN)
}

func (m Meta) Validate() []Issue {
	m.Normalize()
	var out []Issue
	if m.Schema != Schema {
		out = append(out, issue("FBH002", "schema", "schema 必须为 "+Schema))
	}
	if !honeypotIDPattern.MatchString(m.ID) {
		out = append(out, issue("FBH002", "id", "id 必须匹配 ^[a-z0-9][a-z0-9._-]{0,63}$"))
	}
	if strings.TrimSpace(m.Name) == "" || len(m.Name) > 160 {
		out = append(out, issue("FBH002", "name", "name 需要 1–160 个字符"))
	}
	if !honeypotVerPattern.MatchString(m.Version) {
		out = append(out, issue("FBH002", "version", "version 无效"))
	}
	if len(m.Description) > 1200 {
		out = append(out, issue("FBH002", "description", "description 不能超过 1200 个字符"))
	}
	if strings.TrimSpace(m.Vulnerability.Type) == "" {
		out = append(out, issue("FBH002", "vulnerability.type", "缺少漏洞类型"))
	}
	if m.Vulnerability.Severity != "" && !slices.Contains([]string{"low", "medium", "high", "critical"}, m.Vulnerability.Severity) {
		out = append(out, issue("FBH002", "vulnerability.severity", "severity 必须是 low/medium/high/critical"))
	}
	out = append(out, validateEntry(m.Entry)...)
	out = append(out, validateRouter(m.Router)...)
	out = append(out, validateRuntime(m.Runtime)...)
	out = append(out, validateCapture(m.Capture)...)
	if m.RetentionDays < 1 || m.RetentionDays > 30 {
		out = append(out, issue("FBH002", "retentionDays", "retentionDays 必须为 1–30"))
	}
	out = append(out, validateAssets(m.Assets)...)
	out = append(out, validateDecoys("decoys", m.Decoys)...)
	out = append(out, validateVPNConfig(m.VPN)...)
	if len(m.Tests) > 32 {
		out = append(out, issue("FBH050", "tests", "tests 最多 32 条"))
	}
	names := map[string]bool{}
	for i, tc := range m.Tests {
		field := "tests[" + itoa(i) + "]"
		if strings.TrimSpace(tc.Name) == "" || names[tc.Name] {
			out = append(out, issue("FBH050", field+".name", "测试名称不能为空或重复"))
		}
		names[tc.Name] = true
		if !strings.HasPrefix(tc.Request.Path, "/") || len(tc.Request.Path) > 1024 {
			out = append(out, issue("FBH050", field+".request.path", "测试路径必须以 / 开头"))
		}
		if tc.Request.Method == "" {
			out = append(out, issue("FBH050", field+".request.method", "测试缺少 HTTP 方法"))
		}
		switch tc.Request.TokenSource {
		case "", "path", "header", "body", "decoy":
		default:
			out = append(out, issue("FBH131", field+".request.tokenSource", "tokenSource 必须是 path/header/body/decoy"))
		}
		if tc.Expect.Status != 0 && (tc.Expect.Status < 200 || tc.Expect.Status > 599) {
			out = append(out, issue("FBH050", field+".expect.status", "期望状态码必须为 200–599"))
		}
		if len(tc.Expect.BodyContains) > 1024 {
			out = append(out, issue("FBH050", field+".expect.bodyContains", "bodyContains 不能超过 1024 个字符"))
		}
		if tc.Expect.Reports < 0 || tc.Expect.Reports > 8 {
			out = append(out, issue("FBH050", field+".expect.reports", "reports 必须为 0–8"))
		}
	}
	return out
}

func validateEntry(e Entry) []Issue {
	var out []Issue
	switch e.Mode {
	case "header", "html-comment":
	default:
		out = append(out, issue("FBH031", "entry.mode", "entry.mode 必须是 header 或 html-comment"))
	}
	if e.Mode == "header" {
		if _, err := ValidateHeaderName(e.HeaderName); err != nil {
			out = append(out, issue("FBH033", "entry.headerName", err.Error()))
		}
	} else if e.HeaderName != "" {
		out = append(out, issue("FBH031", "entry.headerName", "html-comment 模式下 headerName 必须为空"))
	}
	if !validSitePath(e.PathScope) {
		out = append(out, issue("FBH040", "entry.pathScope", "pathScope 必须是同站绝对路径"))
	}
	if e.Match != "exact" && e.Match != "prefix" {
		out = append(out, issue("FBH040", "entry.match", "match 必须是 exact 或 prefix"))
	}
	if e.InjectOn != "html" && e.InjectOn != "all2xx" {
		out = append(out, issue("FBH040", "entry.injectOn", "injectOn 必须是 html 或 all2xx"))
	}
	if len(e.ExcludePaths) > 16 {
		out = append(out, issue("FBH040", "entry.excludePaths", "excludePaths 最多 16 条"))
	}
	for i, path := range e.ExcludePaths {
		if !validSitePath(path) {
			out = append(out, issue("FBH040", "entry.excludePaths["+itoa(i)+"]", "排除路径必须是同站绝对路径"))
		}
	}
	return out
}

func validateRouter(r Router) []Issue {
	var out []Issue
	if !validSitePath(r.BasePath) || r.BasePath == "/" || strings.HasPrefix(r.BasePath, "/api") || strings.HasPrefix(r.BasePath, "/.firebreak") || strings.HasPrefix(r.BasePath, "/__firebreak") {
		out = append(out, issue("FBH040", "router.basePath", "basePath 非法或与保留路径冲突"))
	}
	if len(r.Methods) == 0 || len(r.Methods) > 8 {
		out = append(out, issue("FBH040", "router.methods", "methods 需要 1–8 个方法"))
	}
	for i, method := range r.Methods {
		if !slices.Contains(validMethods, method) {
			out = append(out, issue("FBH040", "router.methods["+itoa(i)+"]", "HTTP 方法无效"))
		}
	}
	out = append(out, validateTrigger(r.Trigger)...)
	if r.Token.Binding != "ip" {
		out = append(out, issue("FBH114", "router.token.binding", "v1 只支持 ip 绑定"))
	}
	if r.Token.TTLSeconds < 300 || r.Token.TTLSeconds > 86400 {
		out = append(out, issue("FBH040", "router.token.ttlSeconds", "token TTL 必须为 300–86400 秒"))
	}
	if r.Token.MaxSessions < 128 || r.Token.MaxSessions > 16384 {
		out = append(out, issue("FBH040", "router.token.maxSessions", "maxSessions 必须为 128–16384"))
	}
	if r.Token.CrossIP != "link-session" {
		out = append(out, issue("FBH040", "router.token.crossIP", "crossIP 只支持 link-session；跨 IP 请求必须归并，不能拒绝"))
	}
	if r.Token.MergeLimit < 1 || r.Token.MergeLimit > 100 {
		out = append(out, issue("FBH040", "router.token.mergeLimit", "mergeLimit 必须为 1–100"))
	}
	if !validTokenPrefix(r.Token.Prefix) {
		out = append(out, issue("FBH040", "router.token.prefix", "token prefix 必须为 1–32 位字母/数字/._-，且不能包含 --"))
	}
	if r.Token.Length < 6 || r.Token.Length > 8 {
		out = append(out, issue("FBH040", "router.token.length", "token base length 必须为 6–8 位"))
	}
	if r.Token.SuffixLength < 2 || r.Token.SuffixLength > 4 {
		out = append(out, issue("FBH040", "router.token.suffixLength", "token suffix length 必须为 2–4 位"))
	}
	return out
}

var tokenPrefixPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

func validTokenPrefix(prefix string) bool {
	return tokenPrefixPattern.MatchString(prefix) && !strings.Contains(prefix, "--")
}

func validateTrigger(t Trigger) []Issue {
	var out []Issue
	hasPath, hasHeader := slices.Contains(t.Sources, "path"), slices.Contains(t.Sources, "header")
	if !hasPath && !hasHeader {
		out = append(out, issue("FBH113", "router.trigger.sources", "至少需要 path 或 header 触发"))
	}
	if slices.Contains(t.Sources, "body") {
		out = append(out, issue("FBH113", "router.trigger.sources", "请求体永远不能用于触发"))
	}
	if !t.DenyBody {
		out = append(out, issue("FBH113", "router.trigger.denyBody", "denyBody 必须为 true"))
	}
	if len(t.HeaderTriggers) > 8 {
		out = append(out, issue("FBH033", "router.trigger.headerTriggers", "headerTriggers 最多 8 项"))
	}
	if len(t.HeaderTriggers) > 0 && (len(t.HeaderNames) > 0 || t.HeaderPattern != "" || (t.HeaderExtract != "" && t.HeaderExtract != "auto")) {
		out = append(out, issue("FBH036", "router.trigger", "headerTriggers 与 headerNames/headerExtract 互斥"))
	}
	if hasHeader && len(t.HeaderTriggers) == 0 && len(t.HeaderNames) == 0 {
		out = append(out, issue("FBH033", "router.trigger.headerNames", "header 触发需要配置 headerTriggers 或 headerNames"))
	}
	seen := map[string]bool{}
	for i, ht := range t.HeaderTriggers {
		field := "router.trigger.headerTriggers[" + itoa(i) + "]"
		name, err := ValidateHeaderName(ht.Name)
		if err != nil {
			out = append(out, issue("FBH033", field+".name", err.Error()))
			continue
		}
		if seen[strings.ToLower(name)] {
			out = append(out, issue("FBH033", field+".name", "Header 名称重复"))
		}
		seen[strings.ToLower(name)] = true
		if !validExtract(ht.Extract) {
			out = append(out, issue("FBH035", field+".extract", "extract 必须是 raw/path/auto/regex"))
		}
		if ht.Extract == "regex" {
			if err := validatePattern(ht.Pattern); err != nil {
				out = append(out, issue("FBH035", field+".pattern", err.Error()))
			}
		}
	}
	if len(t.HeaderTriggers) == 0 {
		if len(t.HeaderNames) > 8 {
			out = append(out, issue("FBH033", "router.trigger.headerNames", "headerNames 最多 8 个"))
		}
		for i, name := range t.HeaderNames {
			field := "router.trigger.headerNames[" + itoa(i) + "]"
			canonical, err := ValidateHeaderName(name)
			if err != nil {
				out = append(out, issue("FBH033", field, err.Error()))
				continue
			}
			if seen[strings.ToLower(canonical)] {
				out = append(out, issue("FBH033", field, "Header 名称重复"))
			}
			seen[strings.ToLower(canonical)] = true
		}
		if !validExtract(t.HeaderExtract) {
			out = append(out, issue("FBH035", "router.trigger.headerExtract", "headerExtract 必须是 raw/path/auto/regex"))
		}
		if t.HeaderExtract == "regex" {
			if err := validatePattern(t.HeaderPattern); err != nil {
				out = append(out, issue("FBH035", "router.trigger.headerPattern", err.Error()))
			}
		}
	}
	return out
}

func validateRuntime(r RuntimeConfig) []Issue {
	var out []Issue
	if r.Engine != "yak" {
		out = append(out, issue("FBH002", "runtime.engine", "v1 只支持 yak"))
	}
	if strings.TrimSpace(r.Entry) == "" || strings.TrimSpace(r.Router) == "" {
		out = append(out, issue("FBH021", "runtime", "必须配置 honeypotEntry 和 honeypotRouter"))
	}
	if r.TimeoutMS < 50 || r.TimeoutMS > 5000 {
		out = append(out, issue("FBH090", "runtime.timeoutMs", "timeoutMs 必须为 50–5000"))
	}
	if r.Pool != 1 {
		out = append(out, issue("FBH002", "runtime.pool", "v1 只支持 pool=1"))
	}
	return out
}

func validateCapture(c CaptureConfig) []Issue {
	var out []Issue
	if c.BodyPrefixBytes < 0 || c.BodyPrefixBytes > 8192 {
		out = append(out, issue("FBH002", "capture.bodyPrefixBytes", "bodyPrefixBytes 必须为 0–8192"))
	}
	if len(c.Headers) > 16 {
		out = append(out, issue("FBH002", "capture.headers", "capture.headers 最多 16 个"))
	}
	for i, name := range c.Headers {
		if err := ValidateRequestHeaderName(name); err != nil {
			out = append(out, issue("FBH034", "capture.headers["+itoa(i)+"]", err.Error()))
		}
	}
	if len(c.SecretFields) > 32 {
		out = append(out, issue("FBH002", "capture.secretFields", "secretFields 最多 32 个"))
	}
	if c.StoreCredentials != "encrypted" && c.StoreCredentials != "redacted" {
		out = append(out, issue("FBH002", "capture.storeCredentials", "storeCredentials 必须是 encrypted 或 redacted"))
	}
	return out
}

func validateAssets(assets []string) []Issue {
	var out []Issue
	if len(assets) > 64 {
		out = append(out, issue("FBH011", "assets", "assets 最多 64 个"))
	}
	seen := map[string]bool{}
	for i, name := range assets {
		field := "assets[" + itoa(i) + "]"
		if !strings.HasPrefix(name, "assets/") || strings.Contains(name, "..") || strings.Contains(name, "\\") || strings.HasPrefix(name, "assets//") {
			out = append(out, issue("FBH010", field, "asset 必须是 assets/ 下的相对路径"))
		}
		if seen[name] {
			out = append(out, issue("FBH010", field, "asset 路径重复"))
		}
		seen[name] = true
	}
	return out
}

var decoyRouteIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,55}$`)

func validateDecoys(fieldPrefix string, decoys []DecoyRoute) []Issue {
	var out []Issue
	if len(decoys) > 16 {
		out = append(out, issue("FBH040", fieldPrefix, "包内路径诱饵最多 16 条"))
	}
	seenID := map[string]bool{}
	seenPath := map[string]bool{}
	for i, d := range decoys {
		field := fieldPrefix + "[" + itoa(i) + "]"
		if !decoyRouteIDPattern.MatchString(d.ID) {
			out = append(out, issue("FBH040", field+".id", "诱饵标识需要 1–56 个字母/数字/._- 字符"))
		}
		if seenID[d.ID] {
			out = append(out, issue("FBH040", field+".id", "诱饵标识重复"))
		}
		seenID[d.ID] = true
		if !validSitePath(d.Path) || d.Path == "/" || strings.HasPrefix(d.Path, "/api/") && strings.HasPrefix(d.Path, "/api/v1/honeypots") || strings.HasPrefix(d.Path, "/.firebreak") || strings.HasPrefix(d.Path, "/__firebreak") || strings.Contains(d.Path, "..") {
			out = append(out, issue("FBH040", field+".path", "诱饵路径必须是站内合法绝对路径且不能为 / 或包含 .."))
		}
		if seenPath[d.Path] {
			out = append(out, issue("FBH040", field+".path", "诱饵路径重复"))
		}
		seenPath[d.Path] = true
		if d.Match != "" && d.Match != "exact" && d.Match != "prefix" {
			out = append(out, issue("FBH040", field+".match", "诱饵匹配模式仅支持 exact 或 prefix"))
		}
		if len(d.Methods) > 8 {
			out = append(out, issue("FBH040", field+".methods", "诱饵 HTTP 方法最多 8 个"))
		}
		for _, m := range d.Methods {
			if !slices.Contains(validMethods, m) {
				out = append(out, issue("FBH040", field+".methods", "包含无效的 HTTP 方法"))
				break
			}
		}
	}
	return out
}

func validateBindingConfig(cfg *BindingConfig) []Issue {
	if cfg == nil {
		return nil
	}
	var out []Issue
	switch cfg.EntryMode {
	case "", "html-comment", "header":
	default:
		out = append(out, issue("FBH031", "config.entryMode", "entryMode 必须是空、html-comment 或 header"))
	}
	if len(cfg.DisabledDecoys) > 32 {
		out = append(out, issue("FBH040", "config.disabledDecoys", "disabledDecoys 最多 32 项"))
	}
	out = append(out, validateDecoys("config.customDecoys", cfg.CustomDecoys)...)
	if cfg.VPNWireGuardEndpoint != "" && !validVPNEndpoint(cfg.VPNWireGuardEndpoint) {
		out = append(out, issue("FBH040", "config.vpnWireGuardEndpoint", "WireGuard 公网接入地址必须是合法的 host:port"))
	}
	if cfg.VPNOpenVPNEndpoint != "" && !validVPNEndpoint(cfg.VPNOpenVPNEndpoint) {
		out = append(out, issue("FBH040", "config.vpnOpenVpnEndpoint", "OpenVPN 公网接入地址必须是合法的 host:port"))
	}
	return out
}

func validVPNEndpoint(value string) bool {
	host, port, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n#;'\"\\") {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

func isPrivateOrCGNATIPv4Prefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return false
	}
	var reserved []netip.Prefix
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		reserved = append(reserved, netip.MustParsePrefix(cidr))
	}
	for _, block := range reserved {
		if block.Overlaps(prefix) && block.Bits() <= prefix.Bits() {
			return true
		}
	}
	return false
}

func validateVPNConfig(cfg *VPNConfig) []Issue {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	var out []Issue
	if !honeypotIDPattern.MatchString(cfg.NetworkName) {
		out = append(out, issue("FBH040", "vpn.networkName", "vpn.networkName 必须匹配 ^[a-z0-9][a-z0-9._-]{0,63}$"))
	}
	prefix, err := netip.ParsePrefix(cfg.Subnet)
	if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Bits() < 16 || prefix.Bits() > 28 || !isPrivateOrCGNATIPv4Prefix(prefix) {
		out = append(out, issue("FBH040", "vpn.subnet", "vpn.subnet 必须是私网或 CGNAT IPv4 CIDR（掩码长度 16–28）"))
	}
	if len(cfg.Protocols) == 0 {
		out = append(out, issue("FBH040", "vpn.protocols", "vpn.protocols 至少需要 wireguard 或 openvpn 之一"))
	}
	for i, proto := range cfg.Protocols {
		if proto != "wireguard" && proto != "openvpn" {
			out = append(out, issue("FBH040", "vpn.protocols["+itoa(i)+"]", "vpn.protocols 仅支持 wireguard 或 openvpn"))
		}
	}
	if len(cfg.Nodes) == 0 || len(cfg.Nodes) > 32 {
		out = append(out, issue("FBH040", "vpn.nodes", "vpn.nodes 需要 1–32 个虚拟内网节点"))
	}
	seenID := map[string]bool{}
	seenAddr := map[netip.Addr]bool{}
	for i, node := range cfg.Nodes {
		field := "vpn.nodes[" + itoa(i) + "]"
		if !honeypotIDPattern.MatchString(node.ID) || seenID[node.ID] {
			out = append(out, issue("FBH040", field+".id", "虚拟节点 id 无效或重复"))
		}
		seenID[node.ID] = true
		if strings.TrimSpace(node.Name) == "" || len(node.Name) > 80 {
			out = append(out, issue("FBH040", field+".name", "虚拟节点名称需要 1–80 个字符"))
		}
		addr, addrErr := netip.ParseAddr(node.Address)
		if addrErr != nil || !addr.Is4() || (err == nil && (!prefix.Contains(addr) || addr == prefix.Addr() || !prefix.Contains(addr.Next()))) {
			out = append(out, issue("FBH040", field+".address", "虚拟节点 address 必须是子网内的可用 IPv4 地址"))
		} else if seenAddr[addr] {
			out = append(out, issue("FBH040", field+".address", "虚拟节点 IP 地址重复"))
		} else {
			seenAddr[addr] = true
		}
		if len(node.Services) == 0 || len(node.Services) > 16 {
			out = append(out, issue("FBH040", field+".services", "每个虚拟节点需要 1–16 个端口服务"))
		}
		seenPort := map[int]bool{}
		for j, svc := range node.Services {
			svcField := field + ".services[" + itoa(j) + "]"
			if svc.Port < 1 || svc.Port > 65535 || seenPort[svc.Port] {
				out = append(out, issue("FBH040", svcField+".port", "端口必须在 1–65535 之间且不能在同一节点重复"))
			}
			seenPort[svc.Port] = true
			switch svc.Protocol {
			case "http", "ssh-banner", "redis-resp", "mysql-greeting", "tcp-banner":
			default:
				out = append(out, issue("FBH040", svcField+".protocol", "服务协议仅支持 http/ssh-banner/redis-resp/mysql-greeting/tcp-banner"))
			}
			if len(svc.Banner) > 512 {
				out = append(out, issue("FBH040", svcField+".banner", "banner 不能超过 512 字节"))
			}
		}
	}
	return out
}

// ValidateBindingConfig validates a standalone BindingConfig update from Core API.
func ValidateBindingConfig(cfg *BindingConfig) []Issue {
	if cfg == nil {
		return nil
	}
	return validateBindingConfig(normalizeBindingConfig(cfg))
}

// Normalized returns a normalized copy of BindingConfig safe for storage and comparison.
func (c *BindingConfig) Normalized() BindingConfig {
	norm := normalizeBindingConfig(c)
	if norm == nil {
		return BindingConfig{}
	}
	return *norm
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}
