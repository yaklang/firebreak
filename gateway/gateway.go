package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/engine"
	"github.com/yaklang/firebreak/honeypot"
	"github.com/yaklang/firebreak/policy"
)

// LocalObserver is an opt-in, in-process tap. Implementations must not block.
// Neither addresses nor request paths belong in the shareable event contract.
type LocalObserver interface {
	ObserveRequest(site, ip string)
	ObserveMatch(policy.Match, contracts.Event)
}

type localRouting interface {
	LocalAccess(site, ip string) (deny, allow bool)
	LocalDecoy(contracts.Policy, string, http.ResponseWriter, *http.Request) bool
}

type Gateway struct {
	routing                                           localRouting
	observer                                          LocalObserver
	config                                            contracts.Policy
	engine                                            *engine.Engine
	decoy                                             http.Handler
	proxy                                             *httputil.ReverseProxy
	transport                                         *http.Transport
	slots                                             chan struct{}
	requests, partial, skipped, failed, blocked, hits atomic.Uint64
}
type Stats struct {
	Requests uint64 `json:"requests"`
	Hits     uint64 `json:"hits"`
	Blocked  uint64 `json:"blocked"`
	Partial  uint64 `json:"partial"`
	Skipped  uint64 `json:"skipped"`
	Failed   uint64 `json:"failed"`
}

func (g *Gateway) Stats() Stats {
	return Stats{g.requests.Load(), g.hits.Load(), g.blocked.Load(), g.partial.Load(), g.skipped.Load(), g.failed.Load()}
}
func (g *Gateway) Current() contracts.Policy { return g.config }

func New(c contracts.Policy, sink contracts.EventSink) (*Gateway, error) {
	return NewWithEngine(c, sink, nil)
}

// NewWithEngine allows an embedding application to share an engine between
// listeners. With a supplied engine the caller owns the sink and hit counters.
func NewWithEngine(c contracts.Policy, sink contracts.EventSink, inspector *engine.Engine) (*Gateway, error) {
	c, err := Normalize(c)
	if err != nil {
		return nil, err
	}
	g := &Gateway{config: c, slots: make(chan struct{}, 8)}
	g.observer, _ = sink.(LocalObserver)
	g.routing, _ = sink.(localRouting)
	g.decoy, err = honeypot.New(sink)
	if err != nil || c.Mode == contracts.Honeypot {
		return g, err
	}
	origin, _ := url.Parse(c.Origin)
	tr := &http.Transport{DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		DisableCompression: true, IdleConnTimeout: 60 * time.Second, MaxIdleConnsPerHost: 32,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 60 * time.Second}
	g.transport = tr
	if c.DecoyPath != "" {
		// A route already in use, a redirect, or an inconclusive check must
		// never silently take an existing business path out of service.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		check := *origin
		check.Path = c.DecoyPath
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, check.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Host = c.Site
		res, err := tr.RoundTrip(req)
		if err != nil {
			return nil, errors.New("无法确认诱导路径是否空闲")
		}
		res.Body.Close()
		if res.StatusCode != 404 {
			return nil, errors.New("上游路径已占用，未启用诱导")
		}
	}
	if inspector == nil {
		g.engine, err = engine.NewLocal()
		if err != nil {
			return nil, err
		}
		g.engine.SetMatchSink(func(m policy.Match) {
			g.hits.Add(1)
			if sink == nil {
				return
			}
			event := MatchEvent(m, !c.Enforce)
			sink.TryRecord(event)
			if g.observer != nil {
				g.observer.ObserveMatch(m, event)
			}
		})
	} else {
		g.engine = inspector
	}
	responses, _ := sink.(interface {
		LocalResponse(site, path, ip string, response *http.Response) bool
	})
	g.proxy = &httputil.ReverseProxy{Transport: tr, Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(origin)
		p.Out.Host = c.Site
		p.SetXForwarded()
		if responses != nil && responses.LocalResponse(c.Site, p.In.URL.Path, "", nil) {
			p.Out.Header.Set("Accept-Encoding", "identity")
		}
	}, ModifyResponse: func(r *http.Response) error {
		var err error
		if !c.Enforce {
			err = capture(r)
		} else {
			err = g.engine.InspectResponse(r, false)
		}
		if err == nil && responses != nil && r.Request != nil {
			ip, _, _ := net.SplitHostPort(r.Request.RemoteAddr)
			responses.LocalResponse(c.Site, r.Request.URL.Path, ip, r)
		}
		return err
	}}
	return g, nil
}

func (g *Gateway) Close() {
	if g.transport != nil {
		g.transport.CloseIdleConnections()
	}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if host(r.Host) != g.config.Site || r.Method == http.MethodConnect || r.URL.IsAbs() {
		http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
		return
	}
	g.requests.Add(1)
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if g.observer != nil {
		g.observer.ObserveRequest(g.config.Site, ip)
	}
	trusted := false
	if g.routing != nil {
		deny, allow := g.routing.LocalAccess(g.config.Site, ip)
		if deny {
			g.blocked.Add(1)
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		if g.routing.LocalDecoy(g.config, ip, w, r) {
			g.hits.Add(1)
			return
		}
		trusted = allow
	}
	if g.config.Mode == contracts.Honeypot || g.config.DecoyPath != "" && r.URL.EscapedPath() == g.config.DecoyPath {
		g.hits.Add(1)
		g.decoy.ServeHTTP(w, r)
		return
	}
	for k := range r.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-firebreak-") {
			r.Header.Del(k)
		}
	}
	if trusted {
		rc := &engine.RequestContext{Host: g.config.Site, ClientIP: ip, Whitelisted: true}
		r = r.WithContext(engine.AttachRequestContext(r.Context(), rc))
	} else if g.config.Enforce {
		rc := &engine.RequestContext{Host: g.config.Site, StartedAt: time.Now(), ClientIP: ip, ExpectResponseHook: true, ProtectionMode: "enforce"}
		defer g.engine.FlushPendingEvidence(rc)
		r = r.WithContext(engine.AttachRequestContext(r.Context(), rc))
		defer engine.ReleaseRequestBodyBudget(r)
		if g.engine.Serve(w, r) {
			g.blocked.Add(1)
			return
		}
	} else {
		select {
		case g.slots <- struct{}{}:
			var x *exchange
			r, x = start(r)
			defer func() { go g.inspect(x) }()
		default:
			g.skipped.Add(1)
		}
	}
	g.proxy.ServeHTTP(w, r)
}

// MatchEvent projects a local match onto the event allow-list. HTTP evidence,
// IPs, payloads and headers never enter the journal.
func MatchEvent(m policy.Match, observe bool) contracts.Event {
	e := contracts.Event{ID: uuid.NewString(), Time: time.Now().UTC(), Kind: "detection",
		Result: contracts.DetectionResult{Action: m.Decision, Suggested: m.WouldDecision,
			Evidence: contracts.Evidence{Rule: m.RuleID, Revision: m.Revision, Severity: m.Severity, Coverage: "matched"}}}
	if observe {
		if e.Result.Suggested == "" && m.Decision != "observe" {
			e.Result.Suggested = m.Decision
		}
		e.Result.Action = "observe"
	}
	if m.SecVec != nil {
		e.Result.Semantic = &contracts.SecVecVerdict{Tier: m.SecVec.TriageTier, CWE: m.SecVec.CWE, Credibility: m.SecVec.Credibility, ClassCN: m.SecVec.ClassCN, Confidence: m.SecVec.Confidence, AttackID: m.SecVec.AttackID, Tactic: m.SecVec.AttackTacticCN}
		if m.SecVec.HTTP != nil {
			e.Result.Semantic.HTTP, _ = json.Marshal(m.SecVec.HTTP)
		}
	}

	return e
}
