package engine

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	p "github.com/yaklang/firebreak/policy"
)

func TestSanitizeRawWireForSecVec(t *testing.T) {
	benignWire := []byte(
		"GET /static/css/apple.css HTTP/1.1\r\n" +
			"Host: 10.24.10.96\r\n" +
			"Referer: http://10.24.10.96/\r\n" +
			"Origin: http://10.24.10.96\r\n" +
			"X-Forwarded-For: 10.47.47.95\r\n" +
			"If-None-Match: \"v1-abcdef\"\r\n" +
			"User-Agent: Mozilla/5.0\r\n\r\n",
	)
	got := string(sanitizeRawWireForSecVec(benignWire))
	for _, stripped := range []string{"Referer:", "Origin:", "X-Forwarded-For:", "If-None-Match:"} {
		if strings.Contains(got, stripped) {
			t.Fatalf("expected benign header %s to be stripped before SecVec, got:\n%s", stripped, got)
		}
	}
	if !strings.Contains(got, "Host: 10.24.10.96\r\n") || !strings.Contains(got, "User-Agent: Mozilla/5.0\r\n\r\n") {
		t.Fatalf("expected request line, Host, User-Agent and CRLF separator preserved, got:\n%q", got)
	}
	if strings.Contains(got, "\r\n\r\n\r\n") {
		t.Fatalf("unexpected triple CRLF in sanitized wire: %q", got)
	}

	// Ensure cloud IMDS and non-http schemes in Referer are NOT stripped so real probes stay visible.
	imdsWire := []byte(
		"GET /api/fetch HTTP/1.1\r\n" +
			"Host: 10.24.10.96\r\n" +
			"Referer: http://169.254.169.254/latest/meta-data/\r\n\r\n",
	)
	if !bytes.Equal(sanitizeRawWireForSecVec(imdsWire), imdsWire) {
		t.Fatalf("cloud IMDS Referer must NOT be stripped")
	}

	gopherWire := []byte(
		"GET /api/fetch HTTP/1.1\r\n" +
			"Host: 10.24.10.96\r\n" +
			"Referer: gopher://127.0.0.1:6379/\r\n\r\n",
	)
	if !bytes.Equal(sanitizeRawWireForSecVec(gopherWire), gopherWire) {
		t.Fatalf("non-http scheme Referer must NOT be stripped")
	}
}

func TestSecVecIntranetStaticAssetsWithRefererNoSSRFAndNeverBlocks(t *testing.T) {
	eng, err := New(t.TempDir(), "edge-intranet")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var mu sync.Mutex
	var matches []p.Match
	eng.SetMatchSink(func(m p.Match) {
		mu.Lock()
		matches = append(matches, m)
		mu.Unlock()
	})
	eng.SetDigestSink(func(m p.Match) {
		mu.Lock()
		matches = append(matches, m)
		mu.Unlock()
	})

	// Even if a legacy snapshot passes Mode=strict + RetireLegacyRegexBuiltins=true,
	// SecVec must never block Edge traffic and must never retire FireTpl rules.
	svCfg := p.DefaultSecVecPolicy()
	svCfg.Mode = p.SecVecModeStrict
	svCfg.RetireLegacyRegexBuiltins = true
	rep, err := eng.Apply(p.Policy{
		Generation: 1,
		Rules:      p.Baseline(),
		SecVec:     svCfg,
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if rep.SecVec == nil || rep.SecVec.RetiredRegexRules != 0 {
		t.Fatalf("expected 0 retired FireTpl rules under SecVec, got %+v", rep.SecVec)
	}

	paths := []string{
		"/static/css/apple.css",
		"/static/img/logo.svg",
		"/static/js/carousel.js",
		"/static/css/main.css?v=20261209",
		"/assets/fonts/inter.woff2",
	}
	for round := 0; round < 3; round++ {
		for _, path := range paths {
			req := httptest.NewRequest(http.MethodGet, "http://10.24.10.96"+path, nil)
			req.Host = "10.24.10.96"
			req.RemoteAddr = "10.47.47.95:54321"
			req.Header.Set("Referer", "http://10.24.10.96/")
			req.Header.Set("Origin", "http://10.24.10.96")
			req.Header.Set("X-Forwarded-For", "10.47.47.95")
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")

			w := httptest.NewRecorder()
			if eng.Serve(w, req) {
				t.Fatalf("round %d path %s unexpectedly blocked with status %d", round, path, w.Code)
			}
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(matches) > 0 {
		t.Fatalf("expected 0 false-positive alerts for intranet static assets with Referer, got %d (first=%+v)", len(matches), matches[0])
	}
}

func TestSecVecNeverBlocksTrafficWithoutFireTplRules(t *testing.T) {
	eng, err := New(t.TempDir(), "edge-secvec-only")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var mu sync.Mutex
	var digests []p.Match
	eng.SetDigestSink(func(m p.Match) {
		mu.Lock()
		digests = append(digests, m)
		mu.Unlock()
	})

	// No FireTpl rules installed: SecVec alone must observe & report digests, NEVER block or Stage-0 quarantine!
	svCfg := p.DefaultSecVecPolicy()
	svCfg.Mode = p.SecVecModeStrict
	svCfg.FlagScoreThreshold = 2.0
	if _, err := eng.Apply(p.Policy{
		Generation: 1,
		Rules:      nil,
		SecVec:     svCfg,
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://10.24.10.96/api/webhook", strings.NewReader(`{"callback":"http://169.254.169.254/latest/meta-data/"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Firebreak-Real-IP", "10.47.47.99")
		rec := httptest.NewRecorder()
		if eng.Serve(rec, req) || rec.Code == http.StatusForbidden {
			t.Fatalf("SecVec must never block request #%d on Edge, got status=%d", i, rec.Code)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(digests) == 0 {
		t.Fatalf("expected SecVec to still emit non-blocking semantic telemetry digests")
	}
	for _, d := range digests {
		if d.Decision != "observe" || d.Mode != "observe" {
			t.Fatalf("expected SecVec digest to have Decision=observe Mode=observe, got %+v", d)
		}
	}
}

func TestSecVecPolicyNeverRetiresLegacyRegexBuiltins(t *testing.T) {
	cases := []*p.SecVecPolicy{
		nil,
		{Enabled: false, Mode: p.SecVecModeBalanced, RetireLegacyRegexBuiltins: true},
		{Enabled: true, Mode: p.SecVecModeObserve, RetireLegacyRegexBuiltins: true},
		{Enabled: true, Mode: p.SecVecModeShadowDiff, RetireLegacyRegexBuiltins: true},
		{Enabled: true, Mode: p.SecVecModeBalanced, RetireLegacyRegexBuiltins: true},
		{Enabled: true, Mode: p.SecVecModeStrict, RetireLegacyRegexBuiltins: true},
	}
	for i, pol := range cases {
		if pol.ShouldRetireLegacyRegexBuiltins() {
			t.Errorf("case %d: ShouldRetireLegacyRegexBuiltins() must always be false", i)
		}
	}
}
