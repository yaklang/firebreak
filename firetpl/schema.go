// Package firetpl implements FireBreak's next-generation L7 YAML WAF template
// engine (schema firebreak-tpl/v1), inspired by yaklang/common/yak/httptpl and
// Nuclei matcher semantics, powered by centralized dual-channel minirehs
// fast_pattern prefiltering, PCRE2-lite (ReDoS-bounded) regexes, streaming
// body peeking, evasion-tolerant multipart parsing, frequency windows, and
// unified HTTP forensic evidence generation.
package firetpl

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	SchemaV1               = "firebreak-tpl/v1"
	MaxYAMLBytes           = 64 << 10
	MaxFastPatternsPerRule = 32
	MaxMatchersPerStage    = 32
	MaxExtractorsPerStage  = 16
	DefaultPriority        = 100
	DefaultResponseMaxBody = 64 << 10
	MaxResponseInspectBody = 256 << 10
	DefaultRequestMaxPeek  = 256 << 10
)

// ChannelConfig holds global policy-level request/response inspection switches.
// Default values (false) keep both channels enabled unless explicitly disabled.
type ChannelConfig struct {
	DisableRequest  bool `json:"disableRequest,omitempty" yaml:"disable_request,omitempty"`
	DisableResponse bool `json:"disableResponse,omitempty" yaml:"disable_response,omitempty"`
}

// ChannelMode represents the effective runtime execution class of a compiled template.
type ChannelMode uint8

const (
	ChannelDisabled ChannelMode = iota
	ChannelRequestOnly
	ChannelResponseOnly
	ChannelDual // Both Request and Response MUST match (Request AND Response).
)

func (m ChannelMode) String() string {
	switch m {
	case ChannelDisabled:
		return "disabled"
	case ChannelRequestOnly:
		return "request"
	case ChannelResponseOnly:
		return "response"
	case ChannelDual:
		return "request+response"
	default:
		return "unknown"
	}
}

type EvidencePreference struct {
	CaptureRequest  *bool  `yaml:"capture_request,omitempty" json:"captureRequest,omitempty"`
	CaptureResponse *bool  `yaml:"capture_response,omitempty" json:"captureResponse,omitempty"`
	RedactSensitive string `yaml:"redact_sensitive,omitempty" json:"redactSensitive,omitempty"` // inherit | none | mask | hash
}

type Meta struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
	Severity    string   `yaml:"severity,omitempty" json:"severity,omitempty"` // info|low|medium|high|critical
	Category    string   `yaml:"category,omitempty" json:"category,omitempty"`
	CWE         string   `yaml:"cwe,omitempty" json:"cwe,omitempty"`
	OWASP       string   `yaml:"owasp,omitempty" json:"owasp,omitempty"`
	Priority    int      `yaml:"priority,omitempty" json:"priority,omitempty"`
	Tags        []string `yaml:"tags,omitempty" json:"tags,omitempty"`
	Author      string   `yaml:"author,omitempty" json:"author,omitempty"`
	References  []string `yaml:"references,omitempty" json:"references,omitempty"`

	DisableRequest  bool                `yaml:"disable_request,omitempty" json:"disableRequest,omitempty"`
	DisableResponse bool                `yaml:"disable_response,omitempty" json:"disableResponse,omitempty"`
	DualDegradeMode string              `yaml:"dual_degrade_mode,omitempty" json:"dualDegradeMode,omitempty"` // skip (default) | degrade
	Evidence        *EvidencePreference `yaml:"evidence,omitempty" json:"evidence,omitempty"`
}

type FastPatternSpec struct {
	Literals        []string `yaml:"literals,omitempty" json:"literals,omitempty"`
	Regex           []string `yaml:"regex,omitempty" json:"regex,omitempty"`
	Binary          []string `yaml:"binary,omitempty" json:"binary,omitempty"`
	CaseInsensitive *bool    `yaml:"case_insensitive,omitempty" json:"caseInsensitive,omitempty"`
	Part            string   `yaml:"part,omitempty" json:"part,omitempty"`
}

func (f *FastPatternSpec) Empty() bool {
	return f == nil || (len(f.Literals) == 0 && len(f.Regex) == 0 && len(f.Binary) == 0)
}

func (f *FastPatternSpec) FoldCase() bool {
	if f == nil || f.CaseInsensitive == nil {
		return true
	}
	return *f.CaseInsensitive
}

type PathFilter struct {
	Include []string `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
}

type ContentTypeFilter struct {
	Include []string `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
}

type LatencyRange struct {
	Min int `yaml:"min,omitempty" json:"min,omitempty"`
	Max int `yaml:"max,omitempty" json:"max,omitempty"`
}

type MatcherSpec struct {
	Name            string   `yaml:"name,omitempty" json:"name,omitempty"`
	Type            string   `yaml:"type" json:"type"` // word | regex | binary | glob | size | status | dsl
	Part            string   `yaml:"part,omitempty" json:"part,omitempty"`
	Words           []string `yaml:"words,omitempty" json:"words,omitempty"`
	Regex           []string `yaml:"regex,omitempty" json:"regex,omitempty"`
	Binary          []string `yaml:"binary,omitempty" json:"binary,omitempty"`
	Glob            []string `yaml:"glob,omitempty" json:"glob,omitempty"`
	Status          []int    `yaml:"status,omitempty" json:"status,omitempty"`
	DSL             []string `yaml:"dsl,omitempty" json:"dsl,omitempty"`
	SizeMin         *int     `yaml:"size_min,omitempty" json:"sizeMin,omitempty"`
	SizeMax         *int     `yaml:"size_max,omitempty" json:"sizeMax,omitempty"`
	Condition       string   `yaml:"condition,omitempty" json:"condition,omitempty"` // or (default for words/regex) | and
	CaseInsensitive bool     `yaml:"case_insensitive,omitempty" json:"caseInsensitive,omitempty"`
	Negative        bool     `yaml:"negative,omitempty" json:"negative,omitempty"`
	FastPattern     bool     `yaml:"fast_pattern,omitempty" json:"fastPattern,omitempty"`
}

type ExtractorSpec struct {
	Name     string   `yaml:"name" json:"name"`
	Type     string   `yaml:"type" json:"type"` // regex | kval
	Part     string   `yaml:"part,omitempty" json:"part,omitempty"`
	Regex    []string `yaml:"regex,omitempty" json:"regex,omitempty"`
	Group    int      `yaml:"group,omitempty" json:"group,omitempty"`
	KVal     []string `yaml:"kval,omitempty" json:"kval,omitempty"`
	Internal bool     `yaml:"internal,omitempty" json:"internal,omitempty"`
}

type RequestSpec struct {
	FastPattern       *FastPatternSpec `yaml:"fast_pattern,omitempty" json:"fastPattern,omitempty"`
	Methods           []string         `yaml:"methods,omitempty" json:"methods,omitempty"`
	Paths             *PathFilter      `yaml:"paths,omitempty" json:"paths,omitempty"`
	Transforms        []string         `yaml:"transforms,omitempty" json:"transforms,omitempty"`
	MatchersCondition string           `yaml:"matchers-condition,omitempty" json:"matchersCondition,omitempty"`
	Matchers          []MatcherSpec    `yaml:"matchers,omitempty" json:"matchers,omitempty"`
	Extractors        []ExtractorSpec  `yaml:"extractors,omitempty" json:"extractors,omitempty"`
	MaxInspectBytes   int              `yaml:"max_inspect_bytes,omitempty" json:"maxInspectBytes,omitempty"`
}

type ResponseSpec struct {
	FastPattern       *FastPatternSpec   `yaml:"fast_pattern,omitempty" json:"fastPattern,omitempty"`
	MaxBodyBytes      int                `yaml:"max_body_bytes,omitempty" json:"maxBodyBytes,omitempty"`
	ContentTypes      *ContentTypeFilter `yaml:"content_types,omitempty" json:"contentTypes,omitempty"`
	Status            []int              `yaml:"status,omitempty" json:"status,omitempty"`
	LatencyMS         *LatencyRange      `yaml:"latency_ms,omitempty" json:"latencyMs,omitempty"`
	Transforms        []string           `yaml:"transforms,omitempty" json:"transforms,omitempty"`
	MatchersCondition string             `yaml:"matchers-condition,omitempty" json:"matchersCondition,omitempty"`
	Matchers          []MatcherSpec      `yaml:"matchers,omitempty" json:"matchers,omitempty"`
	Extractors        []ExtractorSpec    `yaml:"extractors,omitempty" json:"extractors,omitempty"`
}

type FrequencySpec struct {
	Enabled       bool     `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Stage         string   `yaml:"stage,omitempty" json:"stage,omitempty"` // request | response
	Key           []string `yaml:"key,omitempty" json:"key,omitempty"`     // client_ip | host | path | rule_id | header:<name> | var:<name>
	Window        string   `yaml:"window,omitempty" json:"window,omitempty"`
	Threshold     int      `yaml:"threshold,omitempty" json:"threshold,omitempty"`
	UniquePaths   int      `yaml:"unique_paths,omitempty" json:"uniquePaths,omitempty"`
	RatePerSecond int      `yaml:"rate_per_second,omitempty" json:"ratePerSecond,omitempty"`
	WindowParsed  time.Duration `yaml:"-" json:"-"`
}

type SanitizeSpec struct {
	ReplaceMatches bool     `yaml:"replace_matches,omitempty" json:"replaceMatches,omitempty"`
	Mask           string   `yaml:"mask,omitempty" json:"mask,omitempty"`
	StripHeaders   []string `yaml:"strip_headers,omitempty" json:"stripHeaders,omitempty"`
}

type MitigationSpec struct {
	Mode            string            `yaml:"mode,omitempty" json:"mode,omitempty"`     // enforce | observe
	Action          string            `yaml:"action,omitempty" json:"action,omitempty"` // block | rate_limit | ban_ip | sanitize | alert | observe
	StatusCode      int               `yaml:"status_code,omitempty" json:"statusCode,omitempty"`
	ResponseBody    string            `yaml:"response_body,omitempty" json:"responseBody,omitempty"`
	ResponseHeaders map[string]string `yaml:"response_headers,omitempty" json:"responseHeaders,omitempty"`
	BanDuration     string            `yaml:"ban_duration,omitempty" json:"banDuration,omitempty"`
	BanParsed       time.Duration     `yaml:"-" json:"-"`
	Sanitize        *SanitizeSpec     `yaml:"sanitize,omitempty" json:"sanitize,omitempty"`
}

type Template struct {
	Schema              string           `yaml:"schema" json:"schema"`
	ID                  string           `yaml:"id" json:"id"`
	Meta                Meta             `yaml:"meta" json:"meta"`
	RequestFastPattern  *FastPatternSpec `yaml:"request_fast_pattern,omitempty" json:"requestFastPattern,omitempty"`
	ResponseFastPattern *FastPatternSpec `yaml:"response_fast_pattern,omitempty" json:"responseFastPattern,omitempty"`
	Request             *RequestSpec     `yaml:"request,omitempty" json:"request,omitempty"`
	Response            *ResponseSpec    `yaml:"response,omitempty" json:"response,omitempty"`
	Frequency           *FrequencySpec   `yaml:"frequency,omitempty" json:"frequency,omitempty"`
	Mitigation          MitigationSpec   `yaml:"mitigation" json:"mitigation"`
}

var validSeverities = []string{"info", "low", "medium", "high", "critical"}
var validActions = []string{"block", "threshold", "rate_limit", "ban_ip", "sanitize", "alert", "observe"}
var validMatcherTypes = []string{"word", "regex", "binary", "glob", "size", "status", "dsl"}
var validRequestParts = []string{
	"", "method", "path", "raw_uri", "query", "header", "cookie", "user_agent", "referer", "content_type",
	"body", "query_and_body", "raw",
	"multipart_filename", "multipart_part_header", "multipart_field", "multipart_file_head", "multipart_raw",
	// Nuclei / httptpl compatibility aliases:
	"all", "request", "request_url", "request_header", "request_body", "request_raw", "host", "ip",
}
var validResponseParts = []string{
	"", "status", "status_code", "header", "body", "raw", "latency_ms", "all",
}

// ParseYAML parses, normalizes, and strictly validates a firebreak-tpl/v1 template.
func ParseYAML(raw string) (*Template, error) {
	if len(raw) == 0 || len(raw) > MaxYAMLBytes {
		return nil, fmt.Errorf("firetpl YAML 长度需要 1–%d 字节", MaxYAMLBytes)
	}
	if !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return nil, errors.New("firetpl YAML 必须是有效的 UTF-8 文本且不能包含空字符")
	}

	var tpl Template
	dec := yaml.NewDecoder(bytes.NewBufferString(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&tpl); err != nil {
		return nil, fmt.Errorf("firetpl YAML 解析失败：%w", err)
	}
	if tpl.Schema != SchemaV1 {
		return nil, fmt.Errorf("firetpl schema 必须为 %q（当前为 %q）", SchemaV1, tpl.Schema)
	}
	tpl.ID = strings.TrimSpace(tpl.ID)
	if tpl.ID == "" || len(tpl.ID) > 64 || strings.ContainsAny(tpl.ID, " \t\r\n/\\") {
		return nil, errors.New("firetpl id 需要 1–64 个不含空白和路径分隔符的字符")
	}
	tpl.Meta.Name = strings.TrimSpace(tpl.Meta.Name)
	if tpl.Meta.Name == "" || utf8.RuneCountInString(tpl.Meta.Name) > 80 {
		return nil, errors.New("firetpl meta.name 需要 1–80 个字符")
	}
	if tpl.Meta.Severity == "" {
		tpl.Meta.Severity = "high"
	}
	if !slices.Contains(validSeverities, tpl.Meta.Severity) {
		return nil, fmt.Errorf("firetpl 无效严重级别 %q", tpl.Meta.Severity)
	}
	if tpl.Meta.Priority == 0 {
		tpl.Meta.Priority = DefaultPriority
	}
	if tpl.Meta.Priority < 1 || tpl.Meta.Priority > 1000 {
		return nil, errors.New("firetpl meta.priority 必须在 1–1000 之间")
	}
	switch tpl.Meta.DualDegradeMode {
	case "", "skip":
		tpl.Meta.DualDegradeMode = "skip"
	case "degrade":
	default:
		return nil, fmt.Errorf("firetpl meta.dual_degrade_mode 仅支持 skip 或 degrade（当前为 %q）", tpl.Meta.DualDegradeMode)
	}
	if tpl.Meta.Evidence != nil {
		switch tpl.Meta.Evidence.RedactSensitive {
		case "", "inherit", "none", "mask", "hash":
		default:
			return nil, fmt.Errorf("firetpl meta.evidence.redact_sensitive 无效：%q", tpl.Meta.Evidence.RedactSensitive)
		}
	}

	if tpl.RequestFastPattern != nil {
		if tpl.Request == nil {
			return nil, errors.New("定义了 request_fast_pattern 但缺少 request 区块")
		}
		if tpl.Request.FastPattern != nil {
			return nil, errors.New("request_fast_pattern 与 request.fast_pattern 不能同时配置")
		}
		tpl.Request.FastPattern = tpl.RequestFastPattern
		tpl.RequestFastPattern = nil
	}
	if tpl.ResponseFastPattern != nil {
		if tpl.Response == nil {
			return nil, errors.New("定义了 response_fast_pattern 但缺少 response 区块")
		}
		if tpl.Response.FastPattern != nil {
			return nil, errors.New("response_fast_pattern 与 response.fast_pattern 不能同时配置")
		}
		tpl.Response.FastPattern = tpl.ResponseFastPattern
		tpl.ResponseFastPattern = nil
	}

	if tpl.Request == nil && tpl.Response == nil {
		return nil, errors.New("firetpl 模板至少需要定义 request 或 response 区块之一")
	}

	if tpl.Request != nil {
		if err := validateRequestSpec(tpl.Request, tpl.Frequency); err != nil {
			return nil, err
		}
	}
	if tpl.Response != nil {
		if err := validateResponseSpec(tpl.Response, tpl.Frequency); err != nil {
			return nil, err
		}
	}
	if tpl.Frequency != nil {
		if err := validateFrequencySpec(tpl.Frequency, tpl.Request != nil, tpl.Response != nil); err != nil {
			return nil, err
		}
	}
	if err := validateMitigationSpec(&tpl.Mitigation, tpl.Response != nil); err != nil {
		return nil, err
	}
	return &tpl, nil
}

func validateFastPatternSpec(fp *FastPatternSpec, stage string) error {
	if fp == nil {
		return nil
	}
	total := len(fp.Literals) + len(fp.Regex) + len(fp.Binary)
	if total == 0 {
		return fmt.Errorf("%s.fast_pattern 不能为空", stage)
	}
	if total > MaxFastPatternsPerRule {
		return fmt.Errorf("%s.fast_pattern 数量不能超过 %d", stage, MaxFastPatternsPerRule)
	}
	for _, lit := range fp.Literals {
		if len(lit) < 1 {
			return fmt.Errorf("%s.fast_pattern literals 不能包含空串", stage)
		}
	}
	for _, rx := range fp.Regex {
		if strings.TrimSpace(rx) == "" {
			return fmt.Errorf("%s.fast_pattern regex 不能为空", stage)
		}
	}
	for _, bx := range fp.Binary {
		if _, err := parseHexPattern(bx); err != nil {
			return fmt.Errorf("%s.fast_pattern binary 无效：%w", stage, err)
		}
	}
	return nil
}

func validateMatchers(matchers []MatcherSpec, stage string, validParts []string) error {
	if len(matchers) > MaxMatchersPerStage {
		return fmt.Errorf("%s.matchers 最多 %d 条", stage, MaxMatchersPerStage)
	}
	for i := range matchers {
		m := &matchers[i]
		if !slices.Contains(validMatcherTypes, m.Type) {
			return fmt.Errorf("%s.matchers[%d] 无效类型 %q", stage, i, m.Type)
		}
		if !slices.Contains(validParts, m.Part) {
			return fmt.Errorf("%s.matchers[%d] 不支持的 part %q", stage, i, m.Part)
		}
		if m.Condition == "" {
			m.Condition = "or"
		}
		if m.Condition != "and" && m.Condition != "or" {
			return fmt.Errorf("%s.matchers[%d].condition 必须是 and 或 or", stage, i)
		}
		switch m.Type {
		case "word":
			if len(m.Words) == 0 {
				return fmt.Errorf("%s.matchers[%d] word 类型需要 words", stage, i)
			}
			for _, w := range m.Words {
				if w == "" {
					return fmt.Errorf("%s.matchers[%d].words 不能包含空串", stage, i)
				}
			}
		case "regex":
			if len(m.Regex) == 0 {
				return fmt.Errorf("%s.matchers[%d] regex 类型需要 regex", stage, i)
			}
			for _, rx := range m.Regex {
				if rx == "" || len(rx) > 2048 {
					return fmt.Errorf("%s.matchers[%d].regex 长度需要 1–2048", stage, i)
				}
			}
		case "binary":
			if len(m.Binary) == 0 {
				return fmt.Errorf("%s.matchers[%d] binary 类型需要十六进制串", stage, i)
			}
			for _, bx := range m.Binary {
				if _, err := parseHexPattern(bx); err != nil {
					return fmt.Errorf("%s.matchers[%d].binary 无效：%w", stage, i, err)
				}
			}
		case "glob":
			if len(m.Glob) == 0 {
				return fmt.Errorf("%s.matchers[%d] glob 类型需要模式", stage, i)
			}
		case "status":
			if stage != "response" {
				return fmt.Errorf("request 阶段不支持 status matcher")
			}
			if len(m.Status) == 0 {
				return fmt.Errorf("%s.matchers[%d] status 类型需要状态码列表", stage, i)
			}
		case "size":
			if m.SizeMin == nil && m.SizeMax == nil {
				return fmt.Errorf("%s.matchers[%d] size 类型需要 size_min 或 size_max", stage, i)
			}
		case "dsl":
			if len(m.DSL) == 0 {
				return fmt.Errorf("%s.matchers[%d] dsl 类型需要表达式", stage, i)
			}
		}
	}
	return nil
}

func validateExtractors(extractors []ExtractorSpec, stage string, validParts []string) error {
	if len(extractors) > MaxExtractorsPerStage {
		return fmt.Errorf("%s.extractors 最多 %d 条", stage, MaxExtractorsPerStage)
	}
	for i, ex := range extractors {
		if strings.TrimSpace(ex.Name) == "" {
			return fmt.Errorf("%s.extractors[%d] 需要 name", stage, i)
		}
		if !slices.Contains(validParts, ex.Part) {
			return fmt.Errorf("%s.extractors[%d] 不支持的 part %q", stage, i, ex.Part)
		}
		switch ex.Type {
		case "regex":
			if len(ex.Regex) == 0 {
				return fmt.Errorf("%s.extractors[%d] regex 类型需要 regex", stage, i)
			}
		case "kval":
			if len(ex.KVal) == 0 {
				return fmt.Errorf("%s.extractors[%d] kval 类型需要 kval", stage, i)
			}
		default:
			return fmt.Errorf("%s.extractors[%d] 不支持的类型 %q", stage, i, ex.Type)
		}
	}
	return nil
}

func validateRequestSpec(req *RequestSpec, freq *FrequencySpec) error {
	if err := validateFastPatternSpec(req.FastPattern, "request"); err != nil {
		return err
	}
	switch req.MatchersCondition {
	case "", "and", "or":
		if req.MatchersCondition == "" {
			req.MatchersCondition = "and"
		}
	default:
		return fmt.Errorf("request.matchers-condition 必须为 and 或 or")
	}
	for _, t := range req.Transforms {
		if !IsSupportedTransform(t) {
			return fmt.Errorf("request.transforms 不支持的变换 %q", t)
		}
	}
	if req.MaxInspectBytes < 0 || req.MaxInspectBytes > 2<<20 {
		return errors.New("request.max_inspect_bytes 必须在 0–2MiB 之间")
	}
	if err := validateMatchers(req.Matchers, "request", validRequestParts); err != nil {
		return err
	}
	if err := validateExtractors(req.Extractors, "request", validRequestParts); err != nil {
		return err
	}
	hasFilter := len(req.Methods) > 0 || (req.Paths != nil && (len(req.Paths.Include) > 0 || len(req.Paths.Exclude) > 0))
	if len(req.Matchers) == 0 && !hasFilter && (freq == nil || !freq.Enabled) {
		return errors.New("request 区块缺少 matchers、路径/方法过滤或启用的频度策略")
	}
	return nil
}

func validateResponseSpec(resp *ResponseSpec, freq *FrequencySpec) error {
	if err := validateFastPatternSpec(resp.FastPattern, "response"); err != nil {
		return err
	}
	if resp.MaxBodyBytes == 0 {
		resp.MaxBodyBytes = DefaultResponseMaxBody
	}
	if resp.MaxBodyBytes < 0 || resp.MaxBodyBytes > MaxResponseInspectBody {
		return fmt.Errorf("response.max_body_bytes 必须在 1–%d 之间", MaxResponseInspectBody)
	}
	switch resp.MatchersCondition {
	case "", "and", "or":
		if resp.MatchersCondition == "" {
			resp.MatchersCondition = "and"
		}
	default:
		return fmt.Errorf("response.matchers-condition 必须为 and 或 or")
	}
	for _, t := range resp.Transforms {
		if !IsSupportedTransform(t) {
			return fmt.Errorf("response.transforms 不支持的变换 %q", t)
		}
	}
	if err := validateMatchers(resp.Matchers, "response", validResponseParts); err != nil {
		return err
	}
	if err := validateExtractors(resp.Extractors, "response", validResponseParts); err != nil {
		return err
	}
	hasSignal := len(resp.Matchers) > 0 || len(resp.Status) > 0 || resp.LatencyMS != nil || (freq != nil && freq.Enabled)
	if !hasSignal {
		return errors.New("response 区块至少需要状态码、延迟、matchers 或频度条件")
	}
	return nil
}

func validateFrequencySpec(freq *FrequencySpec, hasReq, hasResp bool) error {
	if !freq.Enabled {
		return nil
	}
	if freq.Stage == "" {
		if hasResp {
			freq.Stage = "response"
		} else {
			freq.Stage = "request"
		}
	}
	switch freq.Stage {
	case "request":
		if !hasReq {
			return errors.New("frequency.stage 为 request 时需要定义 request 区块")
		}
	case "response":
		if !hasResp {
			return errors.New("frequency.stage 为 response 时需要定义 response 区块")
		}
	default:
		return errors.New("frequency.stage 仅支持 request 或 response")
	}
	if len(freq.Key) == 0 {
		freq.Key = []string{"client_ip", "host", "rule_id"}
	}
	for _, k := range freq.Key {
		switch {
		case k == "client_ip" || k == "host" || k == "path" || k == "rule_id":
		case strings.HasPrefix(k, "header:") && len(k) > len("header:"):
		case strings.HasPrefix(k, "var:") && len(k) > len("var:"):
		default:
			return fmt.Errorf("frequency.key 不支持的维度 %q", k)
		}
	}
	if freq.RatePerSecond > 0 {
		if freq.RatePerSecond > 100000 {
			return errors.New("frequency.rate_per_second 不能超过 100000")
		}
		if freq.Window == "" {
			freq.Window = "1s"
		}
	}
	if freq.Window == "" {
		freq.Window = "60s"
	}
	dur, err := time.ParseDuration(freq.Window)
	if err != nil || dur < time.Second || dur > 24*time.Hour {
		return errors.New("frequency.window 需要在 1s 到 24h 之间")
	}
	freq.WindowParsed = dur
	if freq.RatePerSecond <= 0 && freq.Threshold <= 0 && freq.UniquePaths <= 0 {
		return errors.New("启用的 frequency 需要配置 threshold、unique_paths 或 rate_per_second")
	}
	return nil
}

func validateMitigationSpec(mit *MitigationSpec, hasResp bool) error {
	if mit.Mode == "" {
		mit.Mode = "enforce"
	}
	if mit.Mode != "enforce" && mit.Mode != "observe" {
		return fmt.Errorf("mitigation.mode 仅支持 enforce 或 observe（当前为 %q）", mit.Mode)
	}
	if mit.Action == "" {
		mit.Action = "block"
	}
	if !slices.Contains(validActions, mit.Action) {
		return fmt.Errorf("mitigation.action 无效：%q", mit.Action)
	}
	if mit.Action == "sanitize" && !hasResp {
		return errors.New("mitigation.action 为 sanitize 时必须配置 response 区块")
	}
	if mit.StatusCode == 0 {
		switch mit.Action {
		case "rate_limit":
			mit.StatusCode = 429
		case "block", "ban_ip", "threshold":
			mit.StatusCode = 403
		}
	}
	if mit.BanDuration != "" {
		dur, err := time.ParseDuration(mit.BanDuration)
		if err != nil || dur < time.Second || dur > 24*time.Hour {
			return errors.New("mitigation.ban_duration 需要在 1s 到 24h 之间")
		}
		mit.BanParsed = dur
	} else if mit.Action == "ban_ip" {
		mit.BanParsed = 10 * time.Minute
	}
	if mit.Sanitize != nil && mit.Sanitize.Mask == "" {
		mit.Sanitize.Mask = "[REDACTED_BY_FIREBREAK]"
	}
	return nil
}

// ResolveChannelMode resolves the effective execution channel according to
// global policy switches, per-rule meta switches, and dual_degrade_mode.
func ResolveChannelMode(hasReq, hasResp bool, meta Meta, global ChannelConfig) ChannelMode {
	effDisableReq := global.DisableRequest || meta.DisableRequest
	effDisableResp := global.DisableResponse || meta.DisableResponse

	switch {
	case hasReq && !hasResp:
		if effDisableReq {
			return ChannelDisabled
		}
		return ChannelRequestOnly
	case !hasReq && hasResp:
		if effDisableResp {
			return ChannelDisabled
		}
		return ChannelResponseOnly
	case hasReq && hasResp:
		if !effDisableReq && !effDisableResp {
			return ChannelDual
		}
		if effDisableReq && effDisableResp {
			return ChannelDisabled
		}
		if meta.DualDegradeMode != "degrade" {
			return ChannelDisabled
		}
		if !effDisableReq {
			return ChannelRequestOnly
		}
		return ChannelResponseOnly
	default:
		return ChannelDisabled
	}
}
