package honeypot

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Registry owns the loaded packages, token signer and shared session store for
// one Edge process. A View pins a routing snapshot to concrete runtimes.
type Registry struct {
	mu       sync.RWMutex
	edgeID   string
	signer   *Signer
	sessions *Store
	events   *EventIndex
	entries  map[string]*runtimeEntry
	// byPackage keeps runtime keys newest-last so rollback and package
	// retention can address a specific sha256 instead of only the latest.
	byPackage map[string][]string
	retired   []*Runtime
	closing   chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool
	logf      func(level, message string)
	sink      func(CaptureEvent)
	eventSink func(CaptureEvent)
}

type runtimeEntry struct {
	runtime *Runtime
	pkg     *Package
	binding Binding
}

func runtimeKey(packageID, hash string) string { return packageID + "@" + hash }

type CaptureEvent struct {
	At             time.Time         `json:"at"`
	Kind           string            `json:"kind"`
	Fields         map[string]string `json:"fields,omitempty"`
	Notes          string            `json:"notes,omitempty"`
	SessionID      string            `json:"sessionId"`
	GroupID        string            `json:"groupId"`
	RuleID         string            `json:"ruleId"`
	EdgeID         string            `json:"edgeId"`
	PlanID         string            `json:"planId,omitempty"`
	Site           string            `json:"site,omitempty"`
	PackageSHA256  string            `json:"packageSha256,omitempty"`
	IP             string            `json:"ip"`
	PrimaryIP      string            `json:"primaryIp,omitempty"`
	ObservedIPs    []string          `json:"observedIps,omitempty"`
	CrossIP        bool              `json:"crossIp"`
	MergeLimit     int               `json:"mergeLimit"`
	MergedSessions int               `json:"mergedSessions"`
	MergeOverflow  bool              `json:"mergeOverflow"`
	TokenHash      string            `json:"tokenHash"`
	Commit         string            `json:"commit,omitempty"`
	TokenBase      string            `json:"tokenBase,omitempty"`
	Method         string            `json:"method,omitempty"`
	Path           string            `json:"path,omitempty"`
	UA             string            `json:"ua,omitempty"`
	Referer        string            `json:"referer,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	BodyPrefix     string            `json:"bodyPrefix,omitempty"`
	ResponseStatus int               `json:"responseStatus,omitempty"`
	ResponseBytes  int               `json:"responseBytes,omitempty"`
}

func NewRegistry(edgeID string, signer *Signer, maxSessions int) (*Registry, error) {
	if strings.TrimSpace(edgeID) == "" {
		return nil, errors.New("edgeID 不能为空")
	}
	if signer == nil {
		return nil, errors.New("token signer 不能为空")
	}
	registry := &Registry{
		edgeID: edgeID, signer: signer, sessions: NewStore(maxSessions),
		events: NewEventIndex(4096), entries: map[string]*runtimeEntry{},
		byPackage: map[string][]string{}, closing: make(chan struct{}),
	}
	go registry.sweep()
	return registry, nil
}

func (r *Registry) sweep() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-r.closing:
			return
		case <-ticker.C:
			r.sessions.Sweep()
		}
	}
}

func (r *Registry) SetLogger(fn func(level, message string)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.logf = fn
}

func (r *Registry) SetReportSink(fn func(CaptureEvent)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sink = fn
}

func (r *Registry) Sessions() *Store    { return r.sessions }
func (r *Registry) Events() *EventIndex { return r.events }
func (r *Registry) EdgeID() string      { return r.edgeID }

// Package returns the newest immutable package loaded for a package ID.
func (r *Registry) Package(packageID string) (*Package, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	keys := r.byPackage[packageID]
	if len(keys) == 0 {
		return nil, false
	}
	entry := r.entries[keys[len(keys)-1]]
	if entry == nil {
		return nil, false
	}
	return entry.pkg, true
}

// PackageByHash returns the loaded package for an exact archive hash.
func (r *Registry) PackageByHash(hash string) (*Package, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, entry := range r.entries {
		if entry.pkg.Hash == hash {
			return entry.pkg, true
		}
	}
	return nil, false
}

// Bindings returns the newest loaded version of each package as routing
// bindings. Older retained versions stay addressable by hash for rollback.
func (r *Registry) Bindings() []Binding {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Binding, 0, len(r.byPackage))
	for _, keys := range r.byPackage {
		if len(keys) == 0 {
			continue
		}
		if entry := r.entries[keys[len(keys)-1]]; entry != nil {
			out = append(out, entry.binding)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// AllBindings includes retained older versions, for status and rollback views.
func (r *Registry) AllBindings() []Binding {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Binding, 0, len(r.entries))
	for _, entry := range r.entries {
		out = append(out, entry.binding)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID == out[j].ID {
			return out[i].PackageSHA256 < out[j].PackageSHA256
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// LoadPackage loads a fixed-filesystem package or .fbh archive and registers
// its runtime. The caller decides whether to run the full validation matrix
// (Edge install does; local watch reload only compiles).
func (r *Registry) LoadPackage(location string) (Binding, error) {
	pkg, err := LoadPackage(location)
	if err != nil {
		return Binding{}, err
	}
	return r.Load(pkg)
}

// Load registers an already parsed package. Re-loading the exact same
// package/hash is idempotent; a new hash is kept side by side for rollback.
func (r *Registry) Load(pkg *Package) (Binding, error) {
	if pkg == nil {
		return Binding{}, errors.New("蜜罐包为空")
	}
	if r.closed.Load() {
		return Binding{}, errors.New("蜜罐 registry 已关闭")
	}
	if issues := pkg.Meta.Validate(); len(issues) > 0 {
		return Binding{}, issuesError(issues)
	}
	binding := BindingFromMeta(pkg.Meta.ID, pkg.Hash, pkg.Meta)
	if issues := binding.Validate(); len(issues) > 0 {
		return Binding{}, issuesError(issues)
	}
	key := runtimeKey(pkg.Meta.ID, pkg.Hash)
	r.mu.RLock()
	existing := r.entries[key]
	r.mu.RUnlock()
	if existing != nil {
		return existing.binding, nil
	}
	if pkg.Meta.VPN != nil {
		return Binding{}, errors.New("社区版支持 HTTP 蜜罐包")
	}
	runtime, err := NewRuntime(pkg, binding, RuntimeOptions{})
	if err != nil {
		return Binding{}, err
	}
	r.mu.Lock()
	if r.closed.Load() {
		r.mu.Unlock()
		_ = runtime.Close()
		return Binding{}, errors.New("蜜罐 registry 已关闭")
	}
	if existing = r.entries[key]; existing != nil {
		r.mu.Unlock()
		_ = runtime.Close()
		return existing.binding, nil
	}
	r.entries[key] = &runtimeEntry{runtime: runtime, pkg: pkg, binding: binding}
	keys := append(r.byPackage[pkg.Meta.ID], key)
	// Keep three versions per package. Rollback still works for the previous
	// two hashes; older runtimes drain before closing.
	for len(keys) > 3 {
		oldest := keys[0]
		keys = keys[1:]
		if old := r.entries[oldest]; old != nil {
			delete(r.entries, oldest)
			r.retireLocked(old.runtime)
		}
	}
	r.byPackage[pkg.Meta.ID] = keys
	r.mu.Unlock()
	r.log("info", "honeypot "+binding.ID+" loaded ("+shortHash(pkg.Hash)+")")
	return binding, nil
}

// Unload removes every retained runtime for one package hash.
func (r *Registry) Unload(hash string) error {
	if strings.TrimSpace(hash) == "" {
		return errors.New("package hash required")
	}
	if r.closed.Load() {
		return errors.New("蜜罐 registry 已关闭")
	}
	r.mu.Lock()
	var removed []*runtimeEntry
	for key, entry := range r.entries {
		if entry.pkg.Hash != hash {
			continue
		}
		delete(r.entries, key)
		removed = append(removed, entry)
		keys := r.byPackage[entry.pkg.Meta.ID]
		filtered := keys[:0]
		for _, candidate := range keys {
			if candidate != key {
				filtered = append(filtered, candidate)
			}
		}
		if len(filtered) == 0 {
			delete(r.byPackage, entry.pkg.Meta.ID)
		} else {
			r.byPackage[entry.pkg.Meta.ID] = filtered
		}
	}
	for _, entry := range removed {
		r.retireLocked(entry.runtime)
	}
	r.mu.Unlock()
	if len(removed) == 0 {
		return errors.New("package hash not loaded")
	}
	r.log("info", "honeypot package unloaded ("+shortHash(hash)+")")
	return nil
}

func shortHash(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

func (r *Registry) retireLocked(runtime *Runtime) {
	if runtime == nil {
		return
	}
	r.retired = append(r.retired, runtime)
	go func() {
		timer := time.NewTimer(30 * time.Second)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.closing:
			return
		}
		_ = runtime.Close()
		r.mu.Lock()
		for i, candidate := range r.retired {
			if candidate == runtime {
				r.retired = append(r.retired[:i], r.retired[i+1:]...)
				break
			}
		}
		r.mu.Unlock()
	}()
}

func (r *Registry) lookupLocked(binding Binding) *runtimeEntry {
	packageID := binding.PackageID
	if packageID == "" {
		packageID = binding.ID
	}
	if binding.PackageSHA256 != "" {
		return r.entries[runtimeKey(packageID, binding.PackageSHA256)]
	}
	keys := r.byPackage[packageID]
	if len(keys) == 0 {
		return nil
	}
	return r.entries[keys[len(keys)-1]]
}

func (r *Registry) entryFor(binding Binding) *runtimeEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lookupLocked(binding)
}

// bindingMechanismMatches prevents Core from activating a package with a
// different entry/router/token mechanism than the signed package metadata.
// Rule ID, enablement and plan identity are allowed to differ.
func bindingMechanismMatches(candidate, loaded Binding) bool {
	candidate = candidate.Normalized()
	loaded = loaded.Normalized()
	return reflect.DeepEqual(candidate.Entry, loaded.Entry) &&
		reflect.DeepEqual(candidate.Router, loaded.Router) &&
		reflect.DeepEqual(candidate.Runtime, loaded.Runtime) &&
		reflect.DeepEqual(candidate.VPN, loaded.VPN)
}

// View pins a routing snapshot. Bindings without a loaded runtime are skipped;
// ViewStrict turns that into an activation failure.
func (r *Registry) View(bindings []Binding) *View {
	view := &View{registry: r, entries: map[string]*runtimeEntry{}}
	r.mu.RLock()
	for _, binding := range bindings {
		binding = binding.Normalized()
		if !binding.Enabled {
			continue
		}
		entry := r.lookupLocked(binding)
		if entry == nil || !bindingMechanismMatches(binding, entry.binding) {
			view.missing = append(view.missing, binding.ID)
			continue
		}
		if _, exists := view.entries[binding.ID]; exists {
			view.missing = append(view.missing, binding.ID)
			continue
		}
		view.bindings = append(view.bindings, binding)
		view.entries[binding.ID] = entry
	}
	r.mu.RUnlock()
	for _, id := range view.missing {
		r.log("warn", "honeypot "+id+" runtime unavailable or hash mismatch")
	}
	return view
}

// ViewStrict builds a view and fails when any enabled binding has no READY
// package. Activation paths must use this so Core never sees a false success.
func (r *Registry) ViewStrict(bindings []Binding) (*View, error) {
	view := r.View(bindings)
	if len(view.missing) > 0 {
		return view, fmt.Errorf("蜜罐包未就绪：%s", strings.Join(view.missing, ", "))
	}
	return view, nil
}

type RegistryStats struct {
	Packages int        `json:"packages"`
	Sessions StoreStats `json:"sessions"`
	Events   int        `json:"events"`
}

func (r *Registry) Stats() RegistryStats {
	r.mu.RLock()
	packages := len(r.entries)
	r.mu.RUnlock()
	return RegistryStats{Packages: packages, Sessions: r.sessions.Stats(), Events: r.events.Len()}
}

func (r *Registry) SetEventSink(fn func(CaptureEvent)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.eventSink = fn
}

func (r *Registry) emitEvent(event CaptureEvent) {
	r.mu.RLock()
	sink := r.eventSink
	r.mu.RUnlock()
	if sink != nil {
		sink(event)
	}
}

func (r *Registry) Close() error {
	r.closeOnce.Do(func() {
		r.closed.Store(true)
		close(r.closing)
	})
	r.mu.Lock()
	entries := make([]*runtimeEntry, 0, len(r.entries))
	for _, entry := range r.entries {
		entries = append(entries, entry)
	}
	retired := append([]*Runtime(nil), r.retired...)
	r.entries = map[string]*runtimeEntry{}
	r.byPackage = map[string][]string{}
	r.retired = nil
	r.mu.Unlock()
	var errs []error
	for _, entry := range entries {
		errs = append(errs, entry.runtime.Close())
	}
	for _, runtime := range retired {
		errs = append(errs, runtime.Close())
	}
	return errors.Join(errs...)
}

func (r *Registry) log(level, message string) {
	r.mu.RLock()
	logf := r.logf
	r.mu.RUnlock()
	if logf != nil {
		logf(level, message)
	}
}

func (r *Registry) emit(event CaptureEvent) {
	r.mu.RLock()
	sink := r.sink
	r.mu.RUnlock()
	if sink != nil {
		sink(event)
	}
}

// View is a routing snapshot with concrete runtimes for one site.
type View struct {
	registry *Registry
	bindings []Binding
	entries  map[string]*runtimeEntry
	missing  []string
	planID   string
	site     string
}

// ForSite pins deployment identity to the immutable gateway view.
func (v *View) ForSite(planID, site string) *View {
	if v == nil {
		return nil
	}
	scoped := *v
	scoped.planID, scoped.site = planID, site
	return &scoped
}

func (v *View) Enabled() bool { return v != nil && len(v.bindings) > 0 }

// Missing lists enabled bindings whose package is not READY on this Edge.
func (v *View) Missing() []string {
	if v == nil {
		return nil
	}
	return append([]string(nil), v.missing...)
}

// Ready reports whether a specific routing binding has a runtime in this view.
func (v *View) Ready(ruleID string) bool {
	if v == nil {
		return false
	}
	_, ok := v.entries[ruleID]
	return ok
}

// ActiveDecoys returns the effective in-package decoy routes for a binding,
// combining package-declared decoys (minus disabled ones) and custom routes.
func ActiveDecoys(binding Binding) []DecoyRoute {
	disabled := map[string]bool{}
	if binding.Config != nil {
		for _, id := range binding.Config.DisabledDecoys {
			if clean := strings.TrimSpace(id); clean != "" {
				disabled[clean] = true
			}
		}
	}
	out := make([]DecoyRoute, 0, len(binding.Decoys))
	seenPath := map[string]bool{}
	for _, decoy := range normalizeDecoyRoutes(binding.Decoys) {
		if disabled[decoy.ID] {
			continue
		}
		if decoy.DefaultEnabled != nil && !*decoy.DefaultEnabled {
			continue
		}
		seenPath[decoy.Path] = true
		out = append(out, decoy)
	}
	if binding.Config != nil {
		for _, custom := range normalizeDecoyRoutes(binding.Config.CustomDecoys) {
			if disabled[custom.ID] || seenPath[custom.Path] {
				continue
			}
			out = append(out, custom)
		}
	}
	return out
}

func decoyRouteMatches(request *http.Request, decoy DecoyRoute) bool {
	reqPath := request.URL.EscapedPath()
	if unescaped, err := url.PathUnescape(reqPath); err == nil {
		reqPath = unescaped
	}
	matched := false
	if decoy.Match == "prefix" {
		prefix := strings.TrimSuffix(decoy.Path, "/")
		matched = prefix != "" && (reqPath == prefix || strings.HasPrefix(reqPath, prefix+"/"))
	} else {
		matched = reqPath == decoy.Path
	}
	if !matched {
		return false
	}
	if len(decoy.Methods) == 0 {
		return strings.EqualFold(request.Method, http.MethodGet) || strings.EqualFold(request.Method, http.MethodHead)
	}
	for _, allowed := range decoy.Methods {
		if strings.EqualFold(allowed, request.Method) {
			return true
		}
	}
	return false
}

// Trigger finds a decoy request. A path inside a reserved basePath always
// returns a Match (possibly invalid) so it never reaches the real origin.
func (v *View) Trigger(request *http.Request) (*Match, bool) {
	if v == nil || request == nil {
		return nil, false
	}
	for _, binding := range v.bindings {
		entry := v.entries[binding.ID]
		if entry == nil {
			continue
		}
		result := ExtractToken(request, binding, v.registry.sessions, v.registry.edgeID)
		if result.InvalidPath {
			return &Match{view: v, binding: binding, entry: entry, invalid: true}, true
		}
		if result.Token == "" {
			continue
		}
		if !MethodAllowed(binding, request.Method) {
			return &Match{view: v, binding: binding, entry: entry, invalid: true}, true
		}
		return &Match{
			view: v, binding: binding, entry: entry, token: result.Token,
			payload: result.Payload, source: result.Source, subpath: result.Subpath,
			headerName: result.HeaderName,
		}, true
	}
	for _, binding := range v.bindings {
		entry := v.entries[binding.ID]
		if entry == nil {
			continue
		}
		for _, decoy := range ActiveDecoys(binding) {
			if decoyRouteMatches(request, decoy) {
				reqPath := request.URL.Path
				if reqPath == "" {
					reqPath = decoy.Path
				}
				return &Match{
					view: v, binding: binding, entry: entry,
					source: "decoy", subpath: reqPath, decoyID: decoy.ID,
					entryOnly: decoy.EntryOnly || IsPublicEntrySurfacePath(reqPath),
				}, true
			}
		}
	}
	return nil, false
}

// Inject applies the entry to a normal origin response. It executes
// honeypotEntry for the current IP and returns whether anything was injected.
func (v *View) Inject(response *http.Response) (bool, error) {
	if v == nil || response == nil || response.Request == nil {
		return false, nil
	}
	request := response.Request
	if response.StatusCode < 200 || response.StatusCode >= 300 || response.StatusCode == http.StatusPartialContent ||
		response.Header.Get("Content-Range") != "" {
		return false, nil
	}
	html := isHTMLResponse(response)
	encoding := strings.ToLower(strings.TrimSpace(response.Header.Get("Content-Encoding")))
	if encoding != "" && encoding != "identity" {
		return false, nil
	}
	injected := false
	for _, binding := range v.bindings {
		entry := v.entries[binding.ID]
		if entry == nil {
			continue
		}
		if binding.Config != nil && binding.Config.EntryEnabled != nil && !*binding.Config.EntryEnabled {
			continue
		}
		entryCfg := binding.Entry
		if binding.Config != nil && binding.Config.EntryMode != "" {
			entryCfg.Mode = binding.Config.EntryMode
			if entryCfg.Mode == "header" && entryCfg.HeaderName == "" {
				entryCfg.HeaderName = "X-Gateway-Diag"
			}
		}
		if !entryMatches(request, entryCfg) {
			continue
		}
		if entryCfg.InjectOn == "html" && !html {
			continue
		}
		if entryCfg.Mode == "html-comment" && (!html || strings.EqualFold(request.Method, http.MethodHead)) {
			continue
		}
		ip := ClientIP(request)
		token, _, session, err := v.registry.sessions.Issue(
			binding.ID, siteOf(request), ip, request.UserAgent(), v.registry.edgeID,
			v.registry.signer, binding.Router.Token,
		)
		if err != nil {
			v.registry.log("warn", "honeypot token issue failed: "+redactLogMessage(err.Error()))
			continue
		}
		tokenURL := strings.TrimSuffix(binding.Router.BasePath, "/") + "/" + token
		entryContext := NewEntryContext(entry.pkg, binding, token, tokenURL, ip, request.UserAgent(), request.Referer(), siteOf(request), v.registry.edgeID)
		content, err := entry.runtime.Entry(request.Context(), token, entryContext)
		if err != nil {
			v.registry.log("warn", "honeypot entry failed: "+redactLogMessage(redactToken(err.Error(), token)))
			continue
		}
		if !applyInjection(response, request, entryCfg, content) {
			continue
		}
		v.registry.events.Add(EventInfo{
			At: time.Now().UTC(), Kind: "token_issued", Rule: binding.ID,
			Path: redactToken(request.URL.Path, token), IP: ip,
			UA: redactToken(request.UserAgent(), token), SessionID: session.ID,
			TokenURL: tokenURL,
		})
		v.registry.emitEvent(CaptureEvent{
			At: time.Now().UTC(), Kind: "token_issued", SessionID: session.ID, GroupID: session.GroupID,
			RuleID: binding.ID, EdgeID: v.registry.edgeID, IP: ip, PrimaryIP: session.PrimaryIP,
			PlanID: v.planID, Site: v.site, PackageSHA256: entry.pkg.Hash,
			ObservedIPs: ipList(session), CrossIP: session.CrossIP, MergeLimit: session.MergeLimit,
			MergedSessions: session.MergedSessions, MergeOverflow: session.MergeOverflow,
			TokenHash: TokenHash(token), Commit: session.Commit, TokenBase: session.TokenBase,
			Method: request.Method, Path: redactToken(request.URL.Path, token),
			UA: redactToken(request.UserAgent(), token), Referer: redactToken(request.Referer(), token),
		})
		injected = true
	}
	return injected, nil
}

// HitSummary summarizes a valid decoy interaction served by Match.Serve so the
// Edge gateway can immediately link honeypot hits to site shield and punishment
// runtimes without waiting for a Core round-trip.
type HitSummary struct {
	Valid       bool
	EntryOnly   bool
	RuleID      string
	PlanID      string
	Site        string
	SessionID   string
	GroupID     string
	IP          string
	PrimaryIP   string
	ObservedIPs []string
	CrossIP     bool
	ReportKinds []string
}

// Match handles one decoy request.
type Match struct {
	view       *View
	binding    Binding
	entry      *runtimeEntry
	token      string
	payload    TokenPayload
	source     string
	subpath    string
	headerName string
	decoyID    string
	entryOnly  bool
	invalid    bool
	hit        HitSummary
}

// EntryOnly reports whether this match targets a public bait-dropper entry
// surface (such as /robots.txt or /llms.txt) that only issues a token lure and
// must not be counted as a confirmed honeypot trap hit.
func (m *Match) EntryOnly() bool {
	return m != nil && m.entryOnly
}

// HitSummary returns the recorded summary after Serve handles a valid decoy request.
func (m *Match) HitSummary() HitSummary {
	if m == nil {
		return HitSummary{}
	}
	return m.hit
}

// Deny answers a reserved decoy path without serving the honeypot. It is used
// when the site is in observe mode: the path must not leak the real origin.
func (m *Match) Deny(w http.ResponseWriter) {
	writeDecoy404(w)
}

func (m *Match) Serve(w http.ResponseWriter, request *http.Request) {
	m.ServeObserved(w, request, nil)
}

// ServeObserved runs the same handler with an optional, synchronous report
// observer scoped to this one request. A process-wide sink cannot disambiguate
// concurrent visits using the same token and URL.
func (m *Match) ServeObserved(w http.ResponseWriter, request *http.Request, observe func(CaptureEvent)) {
	if m == nil || m.invalid {
		writeDecoy404(w)
		return
	}
	registry := m.view.registry
	ip := ClientIP(request)
	var session *Session
	if m.source == "decoy" {
		token, payload, issuedSession, err := registry.sessions.Issue(
			m.binding.ID, siteOf(request), ip, request.UserAgent(), registry.edgeID,
			registry.signer, m.binding.Router.Token,
		)
		if err != nil {
			registry.log("warn", "honeypot decoy token issue failed: "+redactLogMessage(err.Error()))
			writeDecoy404(w)
			return
		}
		m.token = token
		m.payload = payload
		session = issuedSession
	} else {
		session, _, _ = registry.sessions.GetOrResume(
			m.payload, ip, request.UserAgent(), registry.signer.IPMatches(m.payload, ip),
			m.binding.Router.Token.MergeLimit,
		)
	}
	if session.Site == "" {
		session.Site = siteOf(request)
	}
	tokenURL := strings.TrimSuffix(m.binding.Router.BasePath, "/") + "/" + m.token
	writer := NewGuardedWriter(m.entry.pkg, m.entry.pkg.Meta.Limits.MaxResponseBytes)
	routerContext := NewRouterContext(
		m.entry.pkg, m.binding, session, request, registry.sessions, registry.events,
		m.token, tokenURL, m.subpath, m.source, m.headerName, ip, registry.edgeID,
	)
	routerContext.SetDecoyID(m.decoyID)
	routerContext.SetLogf(registry.log)
	routerRequest := buildRouterRequest(request, m.entry.pkg, session, m)
	summary := captureRequestSummary(request, routerRequest, m.entry.pkg.Meta.Capture)
	baseEvent := func(kind string, status, bytes int) CaptureEvent {
		headers := make(map[string]string, len(summary.Headers))
		for name, value := range summary.Headers {
			headers[name] = redactToken(value, m.token)
		}
		return CaptureEvent{
			At: time.Now().UTC(), Kind: kind,
			SessionID: session.ID, GroupID: session.GroupID, RuleID: m.binding.ID,
			EdgeID: registry.edgeID, IP: ip, PrimaryIP: session.PrimaryIP,
			PlanID: m.view.planID, Site: m.view.site, PackageSHA256: m.entry.pkg.Hash,
			ObservedIPs: ipList(session), CrossIP: session.CrossIP,
			MergeLimit: session.MergeLimit, MergedSessions: session.MergedSessions,
			MergeOverflow: session.MergeOverflow, TokenHash: TokenHash(m.token),
			Commit: session.Commit, TokenBase: session.TokenBase, Method: request.Method,
			Path: redactToken(request.URL.Path, m.token), UA: redactToken(request.UserAgent(), m.token),
			Referer: redactToken(request.Referer(), m.token), Headers: headers,
			BodyPrefix:     redactToken(summary.BodyPrefix, m.token),
			ResponseStatus: status, ResponseBytes: bytes,
		}
	}
	const maxReportsPerRequest = 8
	var pendingMu sync.Mutex
	var pending []Report
	report := func(value map[string]any) bool {
		if m.entryOnly {
			// Public bait-dropper entry surfaces (/robots.txt, /llms.txt, etc.)
			// only mint and serve personalized token lures; suppress trap
			// capture reports until the visitor actually follows a tokenized
			// endpoint or sends the token header.
			return true
		}
		parsed, err := ParseReport(value)
		if err != nil {
			registry.log("warn", "honeypot report rejected: "+err.Error())
			return false
		}
		pendingMu.Lock()
		if len(pending) >= maxReportsPerRequest {
			pendingMu.Unlock()
			registry.log("warn", "honeypot report budget exceeded")
			return false
		}
		pending = append(pending, parsed)
		pendingMu.Unlock()
		registry.sessions.IncCapture(session.ID)
		return true
	}
	emitCapture := func(parsed Report, status, responseBytes int) {
		event := baseEvent(parsed.Kind, status, responseBytes)
		event.Fields = redactFields(parsed.Fields, m.token, m.entry.pkg.Meta.Capture)
		event.Notes = redactToken(parsed.Notes, m.token)
		registry.emit(event)
		if observe != nil {
			observe(event)
		}
		registry.events.Add(EventInfo{
			At: event.At, Kind: "report", Rule: m.binding.ID, Path: event.Path,
			IP: ip, UA: event.UA, SessionID: session.ID, ReportKind: parsed.Kind,
		})
	}
	routerErr := m.entry.runtime.Router(request.Context(), m.token, routerRequest, writer, report, routerContext)
	finalStatus, responseBytes := http.StatusNotFound, 0
	// A canceled router can still be unwinding in the VM worker.
	if routerErr == nil {
		finalStatus, responseBytes = writer.Status(), writer.BodySize()
		if !m.entryOnly {
			if asset := writer.AssetName(); asset != "" {
				report(map[string]any{
					"kind": "download",
					"fields": map[string]any{
						"asset": asset, "sha256": writer.AssetSHA256(),
						"size": responseBytes,
					},
				})
			}
		}
	}
	siteName := m.view.site
	if siteName == "" {
		siteName = session.Site
	}
	if m.entryOnly {
		if routerErr != nil {
			event := baseEvent("router_error", finalStatus, responseBytes)
			event.Notes = redactToken(routerErr.Error(), m.token)
			registry.emitEvent(event)
			registry.log("warn", "honeypot router failed: "+redactLogMessage(redactToken(routerErr.Error(), m.token)))
			writeDecoy404(w)
			return
		}
		if err := writer.Flush(w, request); err != nil {
			event := baseEvent("router_error", http.StatusNotFound, writer.BodySize())
			event.Notes = redactToken(err.Error(), m.token)
			registry.emitEvent(event)
			registry.log("warn", "honeypot response rejected: "+redactLogMessage(redactToken(err.Error(), m.token)))
			writeDecoy404(w)
			return
		}
		m.hit = HitSummary{
			Valid:       false,
			EntryOnly:   true,
			RuleID:      m.binding.ID,
			PlanID:      m.view.planID,
			Site:        siteName,
			SessionID:   session.ID,
			GroupID:     session.GroupID,
			IP:          ip,
			PrimaryIP:   session.PrimaryIP,
			ObservedIPs: ipList(session),
			CrossIP:     session.CrossIP,
		}
		ev := baseEvent("token_issued", writer.Status(), writer.BodySize())
		ev.Fields = map[string]string{
			"source":     "decoy_entry",
			"decoy_id":   m.decoyID,
			"entry_only": "true",
		}
		registry.events.Add(EventInfo{
			At: ev.At, Kind: "token_issued", Rule: m.binding.ID,
			Path: ev.Path, IP: ip, UA: ev.UA, SessionID: session.ID,
			TokenURL: tokenURL,
		})
		registry.emitEvent(ev)
		return
	}
	pendingMu.Lock()
	reports := append([]Report(nil), pending...)
	pendingMu.Unlock()
	reportKinds := make([]string, 0, len(reports))
	for _, parsed := range reports {
		reportKinds = append(reportKinds, parsed.Kind)
		emitCapture(parsed, finalStatus, responseBytes)
	}
	m.hit = HitSummary{
		Valid:       true,
		RuleID:      m.binding.ID,
		PlanID:      m.view.planID,
		Site:        siteName,
		SessionID:   session.ID,
		GroupID:     session.GroupID,
		IP:          ip,
		PrimaryIP:   session.PrimaryIP,
		ObservedIPs: ipList(session),
		CrossIP:     session.CrossIP,
		ReportKinds: reportKinds,
	}
	if routerErr != nil {
		event := baseEvent("router_error", finalStatus, responseBytes)
		event.Notes = redactToken(routerErr.Error(), m.token)
		registry.emitEvent(event)
		registry.log("warn", "honeypot router failed: "+redactLogMessage(redactToken(routerErr.Error(), m.token)))
		writeDecoy404(w)
		return
	}
	if err := writer.Flush(w, request); err != nil {
		event := baseEvent("router_error", http.StatusNotFound, writer.BodySize())
		event.Notes = redactToken(err.Error(), m.token)
		registry.emitEvent(event)
		registry.log("warn", "honeypot response rejected: "+redactLogMessage(redactToken(err.Error(), m.token)))
		writeDecoy404(w)
		return
	}
	registry.events.Add(EventInfo{
		At: time.Now().UTC(), Kind: "hit", Rule: m.binding.ID,
		Path: redactToken(request.URL.Path, m.token), IP: ip,
		UA: redactToken(request.UserAgent(), m.token), SessionID: session.ID,
	})
	registry.emitEvent(baseEvent("hit", writer.Status(), writer.BodySize()))
	if session.MergeOverflow {
		registry.emitEvent(baseEvent("merge_overflow", writer.Status(), writer.BodySize()))
	}
}

func redactToken(value, token string) string {
	if token == "" {
		return value
	}
	return strings.ReplaceAll(value, token, "<token>")
}

type requestSummary struct {
	Headers    map[string]string
	BodyPrefix string
}

// captureRequestSummary keeps a small, credential-safe request summary for the
// outbox. Form password fields are replaced with *** before the event leaves
// the Edge; reports still carry their explicit fields for Core-side storage.
func captureRequestSummary(request *http.Request, routerRequest map[string]any, capture CaptureConfig) requestSummary {
	summary := requestSummary{Headers: map[string]string{}}
	if request == nil {
		return summary
	}
	if values, ok := routerRequest["headers"].(map[string]string); ok {
		for name, value := range values {
			lower := strings.ToLower(strings.TrimSpace(name))
			switch lower {
			case "authorization", "proxy-authorization", "cookie", "set-cookie":
				continue
			}
			if len(summary.Headers) >= 16 {
				break
			}
			summary.Headers[lower] = truncate(value, 512)
		}
	}
	limit := capture.BodyPrefixBytes
	if limit <= 0 {
		return summary
	}
	body, _ := routerRequest["body"].(string)
	if body == "" || strings.HasPrefix(strings.ToLower(request.Header.Get("Content-Type")), "multipart/") {
		return summary
	}
	if len(body) > limit {
		body = body[:limit]
	}
	summary.BodyPrefix = redactBodyFields(body, capture.SecretFields)
	return summary
}

func redactBodyFields(body string, secretFields []string) string {
	if len(secretFields) == 0 {
		return body
	}
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "{") {
		var payload map[string]any
		if json.Unmarshal([]byte(trimmed), &payload) == nil && payload != nil {
			changed := false
			for key := range payload {
				for _, secretName := range secretFields {
					if strings.EqualFold(key, strings.TrimSpace(secretName)) {
						payload[key] = "***"
						changed = true
						break
					}
				}
			}
			if changed {
				if encoded, err := json.Marshal(payload); err == nil {
					return string(encoded)
				}
			}
		}
		return body
	}
	values, err := url.ParseQuery(body)
	if err != nil {
		return body
	}
	changed := false
	for _, name := range secretFields {
		if _, ok := values[name]; ok {
			values.Set(name, "***")
			changed = true
		}
	}
	if !changed {
		return body
	}
	return values.Encode()
}

func redactFields(fields map[string]string, token string, capture CaptureConfig) map[string]string {
	if len(fields) == 0 {
		return nil
	}
	redactSecrets := capture.StoreCredentials == "redacted" && len(capture.SecretFields) > 0
	out := make(map[string]string, len(fields))
	for key, value := range fields {
		cleaned := redactToken(value, token)
		if redactSecrets {
			for _, secretName := range capture.SecretFields {
				if strings.EqualFold(key, strings.TrimSpace(secretName)) {
					cleaned = "[REDACTED]"
					break
				}
			}
		}
		out[key] = cleaned
	}
	return out
}

func ipList(session *Session) []string {
	out := make([]string, 0, len(session.ObservedIPs))
	for _, stat := range session.ObservedIPs {
		out = append(out, stat.IP)
	}
	return out
}

func writeDecoy404(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "<html><body><h1>404 Not Found</h1></body></html>")
}

func siteOf(request *http.Request) string {
	host := request.Host
	if index := strings.LastIndexByte(host, ':'); index > 0 && !strings.Contains(host[index:], "]") {
		host = host[:index]
	}
	return strings.Trim(strings.ToLower(host), "[]")
}

func entryMatches(request *http.Request, entry Entry) bool {
	value := request.URL.Path
	matched := value == entry.PathScope
	if entry.Match == "prefix" {
		matched = strings.HasPrefix(value, entry.PathScope)
	}
	if !matched {
		return false
	}
	for _, excluded := range entry.ExcludePaths {
		if strings.HasPrefix(value, excluded) {
			return false
		}
	}
	return true
}

func isHTMLResponse(response *http.Response) bool {
	media, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "text/html" {
		return false
	}
	charset := strings.ToLower(strings.TrimSpace(params["charset"]))
	if charset != "" && charset != "utf-8" {
		return false
	}
	for _, value := range response.Header.Values("Cache-Control") {
		for _, directive := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(directive), "no-transform") {
				return false
			}
		}
	}
	return true
}

func applyInjection(response *http.Response, request *http.Request, entry Entry, content string) bool {
	if entry.Mode == "header" {
		value := content
		if strings.EqualFold(entry.HeaderName, "Link") {
			value = "<" + content + ">; rel=\"help\""
		}
		response.Header.Add(entry.HeaderName, value)
		clearCacheValidators(response)
		return true
	}
	if entry.Mode != "html-comment" || strings.EqualFold(request.Method, http.MethodHead) {
		return false
	}
	if response.Body == nil || response.Body == http.NoBody {
		return false
	}
	comment := "<!-- " + content + " -->\n"
	origin := bufio.NewReader(response.Body)
	prefix := ""
	if bom, _ := origin.Peek(3); bytes.Equal(bom, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = origin.Discard(3)
		prefix = "\xef\xbb\xbf"
	}
	response.Body = &readCloser{Reader: io.MultiReader(strings.NewReader(prefix+comment), origin), Closer: response.Body}
	if response.ContentLength >= 0 {
		response.ContentLength += int64(len(comment))
		response.Header.Set("Content-Length", fmt.Sprintf("%d", response.ContentLength))
	}
	clearCacheValidators(response)
	return true
}

func clearCacheValidators(response *http.Response) {
	for _, name := range []string{"Etag", "Last-Modified", "Content-Md5", "Digest", "Content-Digest", "Repr-Digest", "Accept-Ranges", "Trailer"} {
		response.Header.Del(name)
	}
	response.Trailer = nil
	response.Header.Set("Cache-Control", "private, no-store")
}

type readCloser struct {
	io.Reader
	io.Closer
}

func buildRouterRequest(request *http.Request, pkg *Package, session *Session, match *Match) map[string]any {
	meta := pkg.Meta
	limit := meta.Limits.MaxRequestBytes
	if limit <= 0 {
		limit = DefaultMaxRequestBytes
	}
	var body []byte
	truncated := false
	if request.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(request.Body, int64(limit)+1))
		if len(body) > limit {
			body = body[:limit]
			truncated = true
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
	}
	_ = request.ParseMultipartForm(1 << 20)
	if request.MultipartForm != nil {
		defer request.MultipartForm.RemoveAll()
	} else {
		_ = request.ParseForm()
	}
	headers := map[string]string{}
	allowed := map[string]bool{}
	for _, name := range meta.Capture.Headers {
		allowed[strings.ToLower(name)] = true
	}
	for name, values := range request.Header {
		lower := strings.ToLower(name)
		if !allowed[lower] || len(values) == 0 {
			continue
		}
		headers[lower] = values[0]
	}
	query := map[string]string{}
	for name, values := range request.URL.Query() {
		if len(query) >= 32 {
			break
		}
		if len(values) > 0 {
			query[name] = values[0]
		}
	}
	form := map[string]string{}
	for name, values := range request.Form {
		if len(form) >= 32 {
			break
		}
		if len(values) > 0 {
			form[name] = values[0]
		}
	}
	files := []map[string]any{}
	if request.MultipartForm != nil {
		hashBudget := 4
		for field, headers := range request.MultipartForm.File {
			for _, header := range headers {
				if len(files) >= 16 {
					break
				}
				entry := map[string]any{
					"field": field, "name": header.Filename, "size": header.Size,
				}
				if hashBudget > 0 {
					if file, err := header.Open(); err == nil {
						hashBudget--
						hash := sha256.New()
						_, _ = io.Copy(hash, io.LimitReader(file, 1<<20))
						_ = file.Close()
						entry["sha256"] = hex.EncodeToString(hash.Sum(nil))
						entry["truncated"] = header.Size > 1<<20
					}
				}
				files = append(files, entry)
			}
		}
	}
	sessionState := map[string]string{}
	for key, value := range session.Step {
		sessionState[key] = value
	}
	assetNames := make([]string, 0, len(pkg.Assets))
	for name := range pkg.Assets {
		assetNames = append(assetNames, name)
	}
	sort.Strings(assetNames)
	path := request.URL.Path
	if match.source == "path" {
		path = match.subpath
	}
	return map[string]any{
		"method":         request.Method,
		"path":           path,
		"original_path":  request.URL.Path,
		"token_source":   match.source,
		"header_name":    match.headerName,
		"query":          query,
		"host":           request.Host,
		"ip":             ClientIP(request),
		"primary_ip":     session.PrimaryIP,
		"cross_ip":       session.CrossIP,
		"merge_overflow": session.MergeOverflow,
		"ua":             request.UserAgent(),
		"referer":        request.Referer(),
		"headers":        headers,
		"body":           string(body),
		"body_truncated": truncated,
		"form":           form,
		"files":          files,
		"token_hash":     TokenHash(match.token),
		"session":        sessionState,
		"asset_names":    assetNames,
		"source":         match.source,
	}
}
