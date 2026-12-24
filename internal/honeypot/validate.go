package honeypot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"time"
)

var reportCallPattern = regexp.MustCompile(`\breport\s*\(`)

type TestResult struct {
	Name          string `json:"name"`
	Pass          bool   `json:"pass"`
	Status        int    `json:"status,omitempty"`
	Triggered     bool   `json:"triggered"`
	ReportKind    string `json:"reportKind,omitempty"`
	Reports       int    `json:"reports,omitempty"`
	CrossIP       bool   `json:"crossIP,omitempty"`
	SameSession   bool   `json:"sameSession,omitempty"`
	MergeOverflow bool   `json:"mergeOverflow,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

type Validation struct {
	Valid      bool         `json:"valid"`
	PackageID  string       `json:"packageId"`
	PackageVer string       `json:"packageVersion"`
	PackageSHA string       `json:"packageSha256"`
	Entry      Entry        `json:"entry"`
	Router     Router       `json:"router"`
	Runtime    []TestResult `json:"runtime"`
	Errors     []Issue      `json:"errors"`
}

type validationSink struct {
	events []CaptureEvent
}

func (s *validationSink) add(event CaptureEvent) { s.events = append(s.events, event) }

const validationIP = "203.0.113.9"
const validationAltIP = "198.51.100.7"

// ValidatePackage compiles a fixed-filesystem package and runs the mandatory
// entry/trigger/body/cross-IP/report/observe matrix plus meta.tests.
func ValidatePackage(location string) (*Validation, error) {
	pkg, err := LoadPackage(location)
	if err != nil {
		return nil, err
	}
	return ValidateLoaded(pkg)
}

// ValidateLoaded runs the same mandatory matrix on an already parsed package.
// Edge installation uses this so a package cannot become READY by compiling
// alone: entry execution, router response and capture behavior must pass.
func ValidateLoaded(pkg *Package) (*Validation, error) {
	if pkg == nil {
		return nil, errors.New("蜜罐包为空")
	}
	result := &Validation{
		PackageID: pkg.Meta.ID, PackageVer: pkg.Meta.Version, PackageSHA: pkg.Hash,
		Entry: pkg.Meta.Entry, Router: pkg.Meta.Router,
		Runtime: []TestResult{}, Errors: []Issue{},
	}
	if issues := pkg.Meta.Validate(); len(issues) > 0 {
		result.Errors = append(result.Errors, issues...)
		return result, nil
	}
	signer, err := NewSigner([]byte("firebreak-validation-key-0001"))
	if err != nil {
		return nil, err
	}
	registry, err := NewRegistry("validation-edge", signer, 512)
	if err != nil {
		return nil, err
	}
	defer registry.Close()
	sink := &validationSink{}
	registry.SetReportSink(sink.add)
	registry.SetLogger(func(level, message string) {})
	binding, err := registry.Load(pkg)
	if err != nil {
		result.Errors = append(result.Errors, issue("FBH020", "runtime", err.Error()))
		return result, nil
	}
	entry := registry.entryFor(binding)
	if entry == nil {
		result.Errors = append(result.Errors, issue("FBH021", "runtime", "蜜罐 runtime 未注册"))
		return result, nil
	}
	view := registry.View([]Binding{binding})
	if !view.Enabled() {
		result.Errors = append(result.Errors, issue("FBH021", "runtime", "蜜罐视图未启用"))
		return result, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	token, payload, _, err := registry.sessions.Issue(
		binding.ID, "example.test", validationIP, "validation", registry.edgeID, signer,
		binding.Router.Token,
	)
	if err != nil {
		result.Errors = append(result.Errors, issue("FBH040", "token", err.Error()))
		return result, nil
	}
	tokenURL := strings.TrimSuffix(binding.Router.BasePath, "/") + "/" + token

	entryContext := NewEntryContext(entry.pkg, binding, token, tokenURL, validationIP, "validation", "", "example.test", registry.edgeID)
	content, entryErr := entry.runtime.Entry(ctx, token, entryContext)
	entryPass := entryErr == nil && (strings.Contains(content, token) || strings.Contains(content, tokenURL))
	result.Runtime = append(result.Runtime, TestResult{
		Name: "entry-exec", Pass: entryPass, Triggered: entryPass,
		Detail: detailOrError(entryErr, redactValidationToken(fmt.Sprintf("content=%q", truncate(content, 120)), token)),
	})

	cacheRequest := validationRequest("GET", binding.Entry.PathScope, validationIP, nil, "")
	cacheResponse := validationOriginResponse(cacheRequest)
	cacheInjected, cacheErr := view.Inject(cacheResponse)
	cachePass := cacheErr == nil && cacheInjected &&
		strings.Contains(strings.ToLower(cacheResponse.Header.Get("Cache-Control")), "no-store") &&
		cacheResponse.Header.Get("ETag") == "" && cacheResponse.Header.Get("Last-Modified") == ""
	result.Runtime = append(result.Runtime, TestResult{
		Name: "cache-injection", Pass: cachePass, Status: cacheResponse.StatusCode,
		Detail: detailOrError(cacheErr, "injected response must be private/no-store with cache validators removed"),
	})

	if len(binding.Entry.ExcludePaths) == 0 {
		result.Runtime = append(result.Runtime, TestResult{Name: "exclude-path", Pass: true, Detail: "no excludePaths configured"})
	} else {
		excludeRequest := validationRequest("GET", binding.Entry.ExcludePaths[0], validationIP, nil, "")
		excludeResponse := validationOriginResponse(excludeRequest)
		excludeInjected, excludeErr := view.Inject(excludeResponse)
		result.Runtime = append(result.Runtime, TestResult{
			Name: "exclude-path", Pass: excludeErr == nil && !excludeInjected,
			Detail: detailOrError(excludeErr, "excluded path must not be injected"),
		})
	}

	pathRequest := validationRequest("GET", tokenURL+"/login", validationIP, nil, "")
	pathResult := serveValidation(view, pathRequest, token)
	result.Runtime = append(result.Runtime, TestResult{
		Name: "path-trigger", Pass: pathResult.Status == http.StatusOK && pathResult.Triggered,
		Status: pathResult.Status, Triggered: pathResult.Triggered, Detail: pathResult.Detail,
	})

	invalidRequest := validationRequest("GET", strings.TrimSuffix(binding.Router.BasePath, "/")+"/invalid-token/login", validationIP, nil, "")
	invalidMatch, invalidTriggered := view.Trigger(invalidRequest)
	invalidStatus := 0
	invalidPass := invalidTriggered && invalidMatch != nil && invalidMatch.invalid
	if invalidPass {
		recorder := httptest.NewRecorder()
		invalidMatch.Deny(recorder)
		invalidStatus = recorder.Code
		invalidPass = recorder.Code == http.StatusNotFound
	}
	result.Runtime = append(result.Runtime, TestResult{
		Name: "invalid-token", Pass: invalidPass, Status: invalidStatus,
		Detail: "invalid token path must return a decoy 404 without a router call",
	})

	if !hasSource(binding.Router.Trigger.Sources, "header") {
		result.Runtime = append(result.Runtime, TestResult{
			Name: "header-trigger", Pass: true, Detail: "header trigger not enabled by meta",
		})
	} else if headerTrigger, headerErr := firstHeaderTrigger(binding.Router.Trigger); headerErr != nil {
		result.Runtime = append(result.Runtime, TestResult{Name: "header-trigger", Pass: false, Detail: headerErr.Error()})
	} else {
		headerRequest := validationRequest("GET", "/login", validationIP, nil, "")
		headerRequest.Header.Set(headerTrigger.Name, headerValueFor(headerTrigger, token, tokenURL))
		headerResult := serveValidation(view, headerRequest, token)
		result.Runtime = append(result.Runtime, TestResult{
			Name: "header-trigger", Pass: headerResult.Status == http.StatusOK && headerResult.Triggered,
			Status: headerResult.Status, Triggered: headerResult.Triggered, Detail: headerResult.Detail,
		})
	}
	if !hasSource(binding.Router.Trigger.Sources, "header") {
		result.Runtime = append(result.Runtime, TestResult{
			Name: "invalid-header-token", Pass: true, Detail: "header trigger not enabled by meta",
		})
	} else if trigger, headerErr := firstHeaderTrigger(binding.Router.Trigger); headerErr != nil {
		result.Runtime = append(result.Runtime, TestResult{Name: "invalid-header-token", Pass: false, Detail: headerErr.Error()})
	} else {
		request := validationRequest("GET", "/login", validationIP, nil, "")
		request.Header.Set(trigger.Name, "not-a-real-token")
		_, triggered := view.Trigger(request)
		result.Runtime = append(result.Runtime, TestResult{
			Name: "invalid-header-token", Pass: !triggered,
			Detail: "invalid header token must not trigger the router",
		})
	}

	bodyRequest := validationRequest("POST", "/login", validationIP, nil, token)
	bodyMatch, bodyTriggered := view.Trigger(bodyRequest)
	if bodyTriggered && bodyMatch != nil && !bodyMatch.invalid {
		result.Runtime = append(result.Runtime, TestResult{Name: "body-token", Pass: false, Triggered: true, Detail: "body token triggered the router"})
	} else {
		result.Runtime = append(result.Runtime, TestResult{Name: "body-token", Pass: true, Triggered: false})
	}

	crossRequest := validationRequest("GET", tokenURL+"/login", validationAltIP, nil, "")
	crossResult := serveValidation(view, crossRequest, token)
	crossInfo := registry.sessions.QuerySession(payload.SessionID)
	crossPass := crossResult.Status == http.StatusOK && crossInfo != nil && crossInfo.CrossIP && len(crossInfo.ObservedIPs) >= 2
	result.Runtime = append(result.Runtime, TestResult{
		Name: "cross-ip", Pass: crossPass, Status: crossResult.Status, Triggered: crossResult.Triggered,
		CrossIP: crossInfo != nil && crossInfo.CrossIP, SameSession: crossInfo != nil && crossInfo.SessionID == payload.SessionID,
		Detail: crossResult.Detail,
	})

	result.Runtime = append(result.Runtime, validateMerge(registry.sessions, signer))

	before := len(sink.events)
	metaReportPassed := false
	for index, tc := range pkg.Meta.Tests {
		testResult, reports := runMetaTest(view, registry, binding, tc, index, sink, before)
		before += reports
		if tc.Expect.ReportKind != "" && testResult.Pass {
			metaReportPassed = true
		}
		result.Runtime = append(result.Runtime, testResult)
	}
	if !metaReportPassed {
		expectsReport := pkg.Bytecode || reportCallPattern.MatchString(stripComments(string(pkg.Script)))
		pass := !expectsReport || len(sink.events) > 0
		detail := "no reportKind test declared; capture path not exercised"
		if !expectsReport {
			detail = "script does not call report"
		}
		result.Runtime = append(result.Runtime, TestResult{
			Name: "report", Pass: pass, Reports: len(sink.events), Detail: detail,
		})
	}

	observeRequest := validationRequest("GET", tokenURL+"/login", validationIP, nil, "")
	if match, ok := view.Trigger(observeRequest); ok {
		recorder := httptest.NewRecorder()
		match.Deny(recorder)
		result.Runtime = append(result.Runtime, TestResult{
			Name: "observe", Pass: recorder.Code == http.StatusNotFound, Status: recorder.Code,
			Detail: "observe 模式必须返回 404，不能落入源站",
		})
	} else {
		result.Runtime = append(result.Runtime, TestResult{Name: "observe", Pass: false, Detail: "token 路径未被识别"})
	}

	result.Valid = len(result.Errors) == 0
	for _, item := range result.Runtime {
		if !item.Pass {
			result.Valid = false
		}
	}
	return result, nil
}

type validationResponse struct {
	Status    int
	Triggered bool
	Body      string
	Detail    string
}

func serveValidation(view *View, request *http.Request, token string) validationResponse {
	match, triggered := view.Trigger(request)
	if !triggered || match == nil {
		return validationResponse{Status: http.StatusNotFound, Triggered: false, Detail: "trigger 未命中"}
	}
	recorder := httptest.NewRecorder()
	match.Serve(recorder, request)
	return validationResponse{
		Status: recorder.Code, Triggered: !match.invalid,
		Body: recorder.Body.String(), Detail: redactValidationToken(truncate(recorder.Body.String(), 120), token),
	}
}

func validationRequest(method, target, ip string, headers map[string]string, body string) *http.Request {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, "http://example.test"+target, reader)
	request.RemoteAddr = ip + ":4444"
	request.Header.Set("X-Firebreak-Real-IP", ip)
	request.Header.Set("User-Agent", "FireBreak-Validation")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	return request
}

func validationOriginResponse(request *http.Request) *http.Response {
	const body = "<html><body>origin</body></html>"
	return &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type":  []string{"text/html; charset=utf-8"},
			"Etag":          []string{"origin-etag"},
			"Last-Modified": []string{"Wed, 21 Oct 2015 07:28:00 GMT"},
		},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       request,
	}
}

func firstHeaderTrigger(trigger Trigger) (HeaderTrigger, error) {
	if len(trigger.HeaderTriggers) > 0 {
		return trigger.HeaderTriggers[0], nil
	}
	if len(trigger.HeaderNames) > 0 {
		return HeaderTrigger{Name: trigger.HeaderNames[0], Extract: trigger.HeaderExtract, Pattern: trigger.HeaderPattern}, nil
	}
	return HeaderTrigger{}, errors.New("没有配置 header 触发")
}

func headerValueFor(trigger HeaderTrigger, token, tokenURL string) string {
	switch trigger.Extract {
	case "path":
		return tokenURL
	case "regex":
		if strings.HasPrefix(strings.TrimSpace(trigger.Pattern), "^Bearer") {
			return "Bearer " + token
		}
		return token
	default:
		return token
	}
}

func runMetaTest(view *View, registry *Registry, binding Binding, tc TestCase, index int, sink *validationSink, reportsBefore int) (TestResult, int) {
	issuerIP := fmt.Sprintf("203.0.113.%d", 100+index)
	requestIP := tc.Request.IP
	if requestIP == "" {
		requestIP = issuerIP
	}
	token, _, _, err := registry.sessions.Issue(
		binding.ID, "example.test", issuerIP, "validation", registry.edgeID, registry.signer,
		binding.Router.Token,
	)
	if err != nil {
		return TestResult{Name: tc.Name, Pass: false, Detail: err.Error()}, 0
	}
	tokenURL := strings.TrimSuffix(binding.Router.BasePath, "/") + "/" + token
	method := tc.Request.Method
	if method == "" {
		method = http.MethodGet
	}
	path := tc.Request.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	var request *http.Request
	switch tc.Request.TokenSource {
	case "body":
		request = validationRequest(method, path, requestIP, tc.Request.Headers, token)
	case "decoy":
		request = validationRequest(method, path, requestIP, tc.Request.Headers, tc.Request.Body)
	case "header":
		trigger, err := firstHeaderTrigger(binding.Router.Trigger)
		if err != nil {
			return TestResult{Name: tc.Name, Pass: false, Detail: err.Error()}, 0
		}
		request = validationRequest(method, path, requestIP, tc.Request.Headers, tc.Request.Body)
		request.Header.Set(trigger.Name, headerValueFor(trigger, token, tokenURL))
	default:
		request = validationRequest(method, tokenURL+path, requestIP, tc.Request.Headers, tc.Request.Body)
	}
	match, triggered := view.Trigger(request)
	result := TestResult{Name: "meta/" + tc.Name, Triggered: triggered}
	if tc.Expect.Triggered != nil && !*tc.Expect.Triggered {
		result.Pass = !triggered
		if triggered {
			result.Detail = "预期不触发，但 router 被调用"
		}
		return result, 0
	}
	if !triggered || match == nil {
		result.Pass = false
		result.Detail = "预期触发，但 router 未调用"
		return result, 0
	}
	recorder := httptest.NewRecorder()
	match.Serve(recorder, request)
	result.Status = recorder.Code
	result.Detail = redactValidationToken(truncate(recorder.Body.String(), 120), token)
	result.Pass = true
	if tc.Expect.Status != 0 && recorder.Code != tc.Expect.Status {
		result.Pass = false
		result.Detail = fmt.Sprintf("状态 %d，期望 %d", recorder.Code, tc.Expect.Status)
	}
	if tc.Expect.BodyContains != "" && !strings.Contains(recorder.Body.String(), tc.Expect.BodyContains) {
		result.Pass = false
		result.Detail = "正文缺少 " + tc.Expect.BodyContains
	}
	reports := len(sink.events) - reportsBefore
	result.Reports = reports
	if tc.Expect.Reports != 0 && reports < tc.Expect.Reports {
		result.Pass = false
		result.Detail = fmt.Sprintf("report %d 条，期望至少 %d 条", reports, tc.Expect.Reports)
	}
	if tc.Expect.ReportKind != "" {
		kind := lastReportKind(sink)
		result.ReportKind = kind
		if kind != tc.Expect.ReportKind {
			result.Pass = false
			result.Detail = "report.kind=" + kind + "，期望 " + tc.Expect.ReportKind
		}
	}
	if tc.Expect.SameSession != nil || tc.Expect.CrossIP != nil {
		payload, ok := registry.sessions.LookupToken(token)
		if !ok {
			result.Pass = false
			result.Detail = "会话不存在或 token 已过期"
			return result, reports
		}
		info := registry.sessions.QuerySession(payload.SessionID)
		if info == nil {
			result.Pass = false
			result.Detail = "会话不存在"
			return result, reports
		}
		result.CrossIP = info.CrossIP
		result.SameSession = true
		if tc.Expect.CrossIP != nil && info.CrossIP != *tc.Expect.CrossIP {
			result.Pass = false
			result.Detail = fmt.Sprintf("crossIP=%v，期望 %v", info.CrossIP, *tc.Expect.CrossIP)
		}
	}
	return result, reports
}

func lastReportKind(sink *validationSink) string {
	if sink != nil && len(sink.events) > 0 {
		return sink.events[len(sink.events)-1].Kind
	}
	return ""
}

func validateMerge(store *Store, signer *Signer) TestResult {
	policy := TokenPolicy{
		Binding: "ip", TTLSeconds: 3600, MaxSessions: DefaultMaxSessions,
		CrossIP: "link-session", MergeLimit: DefaultMergeLimit,
		Prefix: DefaultTokenPrefix, Length: DefaultTokenLength,
	}
	token, payload, session, err := store.Issue("merge-rule", "example.test", validationIP, "validation", "validation-edge", signer, policy)
	if err != nil {
		return TestResult{Name: "merge-limit", Pass: false, Detail: err.Error()}
	}
	_ = token
	_ = session
	for i := 0; i < DefaultMergeLimit+1; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+2)
		_, _, _, _ = store.Issue(fmt.Sprintf("merge-rule-%d", i), "example.test", ip, "validation", "validation-edge", signer, policy)
		store.GetOrResume(payload, ip, "validation", signer.IPMatches(payload, ip), DefaultMergeLimit)
	}
	info, _, overflow := store.GetOrResume(payload, "198.51.100.250", "validation", false, DefaultMergeLimit)
	if info == nil {
		return TestResult{Name: "merge-limit", Pass: false, Detail: "会话不存在"}
	}
	return TestResult{
		Name: "merge-limit", Pass: overflow && info.MergedSessions <= DefaultMergeLimit,
		MergeOverflow: overflow, Detail: fmt.Sprintf("merged=%d overflow=%v", info.MergedSessions, overflow),
	}
}

func firstToken(tokenURL string) string {
	parts := strings.Split(strings.TrimPrefix(tokenURL, "/"), "/")
	if len(parts) >= 2 {
		return parts[len(parts)-1]
	}
	return tokenURL
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "…"
}

func detailOrError(err error, detail string) string {
	if err != nil {
		return err.Error()
	}
	return detail
}

func redactValidationToken(value, token string) string {
	if token == "" {
		return value
	}
	return strings.ReplaceAll(value, token, "<token>")
}
