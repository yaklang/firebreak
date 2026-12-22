package engine

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	p "github.com/yaklang/firebreak/policy"
	"github.com/yaklang/secvec"
)

func TestSecVecV025DeepV3ModelAndCrawlerSuppression(t *testing.T) {
	t.Parallel()

	eng, err := New(t.TempDir(), "secvec-v025-edge")
	if err != nil {
		t.Fatalf("New engine failed: %v", err)
	}
	var induced atomic.Int32
	eng.SetTargetedInductionHook(func(clientIP, host, attackerRole string) {
		induced.Add(1)
	})

	var digests []p.Match
	eng.SetDigestSink(func(m p.Match) {
		digests = append(digests, m)
	})

	if _, err := eng.Apply(p.Policy{
		Generation: 1,
		SecVec:     p.DefaultSecVecPolicy(),
	}); err != nil {
		t.Fatalf("Apply secvec policy failed: %v", err)
	}

	snap := eng.snapshot.Load()
	if snap == nil || snap.secvec == nil || snap.secvec.modelSHA256 != p.SecVecBuiltin {
		t.Fatalf("expected built-in model runtime, got %+v", snap)
	}

	// 1. Benign search & AI crawlers fetching discovery endpoints must produce 0 alerts & 0 inductions.
	crawlerReqs := []struct {
		path string
		ua   string
	}{
		{"/robots.txt", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
		{"/sitemap.xml", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"},
		{"/llms.txt", "ClaudeBot/1.0 (+claudebot@anthropic.com)"},
		{"/.well-known/security.txt", "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"},
	}
	for _, c := range crawlerReqs {
		req := httptest.NewRequest(http.MethodGet, "https://site.example.test"+c.path, nil)
		req.RemoteAddr = "66.249.66.1:44321"
		req.Header.Set("User-Agent", c.ua)
		rec := httptest.NewRecorder()
		blocked := eng.Serve(rec, req)
		if blocked {
			t.Fatalf("crawler %s (%s) must never be blocked", c.path, c.ua)
		}
	}
	if len(digests) != 0 {
		t.Fatalf("expected 0 SecVec alerts on benign crawler discovery traffic, got %d: %+v", len(digests), digests)
	}
	if induced.Load() != 0 {
		t.Fatalf("expected 0 targeted honeypot inductions on benign crawlers, got %d", induced.Load())
	}

	// 2. Real high-confidence exploit payloads (SQLi, CMDi, JNDI, SSRF IMDS) must be detected by DeepV3.
	attacks := []struct {
		name string
		uri  string
	}{
		{"sqli", "/api/users?id=1'%20UNION%20ALL%20SELECT%20username,password%20FROM%20users--"},
		{"cmdi", "/api/ping?host=127.0.0.1;cat%20/etc/passwd"},
		{"ssrf-imds", "/api/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
	}
	for _, tc := range attacks {
		before := len(digests)
		req := httptest.NewRequest(http.MethodGet, "https://site.example.test"+tc.uri, nil)
		req.RemoteAddr = "198.51.100.77:55555"
		req.Header.Set("User-Agent", "curl/8.7.1")
		rec := httptest.NewRecorder()
		blocked := eng.Serve(rec, req)
		if blocked {
			t.Fatalf("SecVec observe-only invariant violated for %s", tc.name)
		}
		if p.SecVecHTTPEnabled && len(digests) > before {
			m := digests[before]
			if m.SecVec == nil || m.SecVec.HTTP == nil || m.SecVec.HTTP.Recommend.Block || m.Decision != "observe" {
				t.Fatalf("missing advisory result for %s or changed decision", tc.name)
			}
		}
		if len(digests) <= before {
			t.Fatalf("expected SecVec DeepV3+GBDT to detect %s (%s)", tc.name, tc.uri)
		}
	}
}

func TestMaxOwnAttackPrimitiveIncludesV025Dimensions(t *testing.T) {
	t.Parallel()
	for _, dim := range []int{
		secvec.DimReconScannerSignal,
		secvec.DimEvasionUnicodeSplit,
		secvec.Dim2xSubOpenRedirect,
		secvec.Dim2xSubCRLFHeaderSplit,
		secvec.Dim2xSubAuthJWTTamper,
		secvec.Dim2xSubURLAuthorityRisk,
	} {
		var v secvec.PVec2x
		v[dim] = 0.87
		if got := maxOwnAttackPrimitive(&v); got < 0.86 {
			t.Errorf("maxOwnAttackPrimitive ignored v0.2.5 dim[%d]: got %.2f, want 0.87", dim, got)
		}
	}
}
