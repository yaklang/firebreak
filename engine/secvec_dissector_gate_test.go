package engine_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	protection "github.com/yaklang/firebreak/engine"
	p "github.com/yaklang/firebreak/policy"
)

func buildSQLUnionProbe() string {
	return strings.Join([]string{"1'", "UN" + "ION", "ALL", "SEL" + "ECT", "username,password", "FR" + "OM", "admin_users--"}, " ")
}

func buildIMDSURL(hostExpr string) string {
	return "http://" + hostExpr + "/latest/meta-data/iam/security-credentials/"
}

func compressBrotliBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	if _, err := bw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := bw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compressZstdBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func compressGzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Gate-E: SecVec Pure Observer (0 Edge blocks, 0 Stage-0 quarantines) + T4/T3/T2/Custom %/Disabled + Stage-3 Leak Bypass
func TestEdgeGateE_SecVecPureObserverAndCredibilityTiers(t *testing.T) {
	eng, err := protection.New(t.TempDir(), "edge-gate-e")
	if err != nil {
		t.Fatal(err)
	}
	svCfg := p.DefaultSecVecPolicy()
	svCfg.TriagePreset = p.SecVecPresetT3
	svCfg.MinCredibility = 0.80
	if _, err := eng.Apply(p.Policy{
		Generation: 1,
		Rules:      nil,
		SecVec:     svCfg,
	}); err != nil {
		t.Fatal(err)
	}

	probe := buildSQLUnionProbe()
	// 1. Send 50 consecutive high-credibility probes from one IP: 0 Edge blocks, 0 Stage-0 quarantines!
	for i := 0; i < 50; i++ {
		body, _ := json.Marshal(map[string]string{"search": probe, "seq": fmt.Sprintf("%d", i)})
		req := httptest.NewRequest(http.MethodPost, "http://app.example.test/api/v1/query", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Firebreak-Real-IP", "198.51.100.201")
		rec := httptest.NewRecorder()
		if eng.Serve(rec, req) {
			t.Fatalf("Gate-E violation: SecVec blocked request #%d (status=%d)", i, rec.Code)
		}
	}
	rep := eng.Report()
	if rep.Blocked != 0 || rep.SecVec == nil || rep.SecVec.ShortCircuited != 0 {
		t.Fatalf("expected 0 blocks and 0 Stage-0 short-circuits, got blocked=%d shortCircuited=%v", rep.Blocked, rep.SecVec)
	}
	if rep.SecVec.DigestsEmitted == 0 {
		t.Fatalf("expected SecVec observation digests to be emitted for T3+/T4 probes")
	}

	// 2. Threshold filtering: raise threshold to 99% (custom 0.99) and verify lower-credibility probe is suppressed
	engHighThresh, err := protection.New(t.TempDir(), "edge-gate-e-99")
	if err != nil {
		t.Fatal(err)
	}
	bypassFalse := false
	if _, err := engHighThresh.Apply(p.Policy{
		Generation: 2,
		SecVec: &p.SecVecPolicy{
			Enabled:                    true,
			Mode:                       p.SecVecModeObserve,
			TriagePreset:               p.SecVecPresetCustom,
			MinCredibility:             0.99,
			BypassThresholdOnConfirmed: &bypassFalse,
		},
	}); err != nil {
		t.Fatal(err)
	}
	ambiguousProbe := "../a/b"
	reqAmb := httptest.NewRequest(http.MethodGet, "http://app.example.test/api/check?path="+ambiguousProbe, nil)
	reqAmb.Header.Set("X-Firebreak-Real-IP", "198.51.100.202")
	if engHighThresh.Serve(httptest.NewRecorder(), reqAmb) {
		t.Fatalf("SecVec must never block")
	}
	rep99 := engHighThresh.Report()
	if rep99.SecVec == nil || rep99.SecVec.DigestsEmitted != 0 || rep99.SecVec.LowCredSuppressed == 0 {
		t.Fatalf("expected 99%% custom threshold to suppress sub-99%% digest, got %+v", rep99.SecVec)
	}

	// 3. Stage-3 response hard content-leak bypass when BypassThresholdOnConfirmed == true (default)
	engStage3, err := protection.New(t.TempDir(), "edge-gate-e-stage3")
	if err != nil {
		t.Fatal(err)
	}
	bypassTrue := true
	if _, err := engStage3.Apply(p.Policy{
		Generation: 3,
		SecVec: &p.SecVecPolicy{
			Enabled:                    true,
			Mode:                       p.SecVecModeObserve,
			TriagePreset:               p.SecVecPresetCustom,
			MinCredibility:             0.99,
			BypassThresholdOnConfirmed: &bypassTrue,
		},
	}); err != nil {
		t.Fatal(err)
	}
	rcLeak := &protection.RequestContext{
		ExpectResponseHook: true,
		StartedAt:          time.Now().UTC(),
		Host:               "app.example.test",
		ClientIP:           "198.51.100.203",
	}
	reqLeak := httptest.NewRequest(http.MethodGet, "http://app.example.test/api/item?id="+strings.ReplaceAll(ambiguousProbe, " ", "%20"), nil)
	reqLeak.Header.Set("X-Firebreak-Real-IP", "198.51.100.203")
	reqLeak = reqLeak.WithContext(protection.AttachRequestContext(reqLeak.Context(), rcLeak))
	if engStage3.Serve(httptest.NewRecorder(), reqLeak) {
		t.Fatalf("SecVec must not block request")
	}
	sqlLeakBody := "ERROR 1064 (42000): You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax"
	respLeak := &http.Response{
		StatusCode: http.StatusInternalServerError,
		Status:     "500 Internal Server Error",
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       io.NopCloser(strings.NewReader(sqlLeakBody)),
		Request:    reqLeak,
	}
	if err := engStage3.InspectResponse(respLeak, false); err != nil {
		t.Fatal(err)
	}
	repStage3 := engStage3.Report()
	if repStage3.SecVec == nil || repStage3.SecVec.DigestsEmitted == 0 {
		t.Fatalf("expected Stage-3 response SQL syntax leak to bypass request threshold and emit confirmed digest")
	}

	// 4. Slow 5.0s benign LLM/report API without time-blind delay primitives -> 0 false Stage-3 alerts!
	engSlow, err := protection.New(t.TempDir(), "edge-gate-e-slow")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engSlow.Apply(p.Policy{Generation: 4, SecVec: p.DefaultSecVecPolicy()}); err != nil {
		t.Fatal(err)
	}
	rcSlow := &protection.RequestContext{
		ExpectResponseHook: true,
		StartedAt:          time.Now().UTC().Add(-5200 * time.Millisecond),
		Host:               "ai.example.test",
		ClientIP:           "198.51.100.204",
	}
	reqSlow := httptest.NewRequest(http.MethodPost, "http://ai.example.test/api/v1/chat", strings.NewReader(`{"prompt":"请总结本季度营收报表趋势"}`))
	reqSlow.Header.Set("Content-Type", "application/json")
	reqSlow.Header.Set("X-Firebreak-Real-IP", "198.51.100.204")
	reqSlow = reqSlow.WithContext(protection.AttachRequestContext(reqSlow.Context(), rcSlow))
	_ = engSlow.Serve(httptest.NewRecorder(), reqSlow)
	respSlow := &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"answer":"本季度整体营收同比增长 18.4%，各业务线运行平稳。"}`)),
		Request:    reqSlow,
	}
	_ = engSlow.InspectResponse(respSlow, false)
	if got := engSlow.Report().SecVec.DigestsEmitted; got != 0 {
		t.Fatalf("expected 0 false Stage-3 digests on 5.2s benign LLM API response, got %d", got)
	}

	// 5. Disabled SecVec engine -> 0 evaluations, 0 digests
	if _, err := engSlow.Apply(p.Policy{
		Generation: 5,
		SecVec:     &p.SecVecPolicy{Enabled: false},
	}); err != nil {
		t.Fatal(err)
	}
	reqDis := httptest.NewRequest(http.MethodGet, "http://ai.example.test/api/q?x="+strings.ReplaceAll(probe, " ", "%20"), nil)
	reqDis.Header.Set("X-Firebreak-Real-IP", "198.51.100.205")
	_ = engSlow.Serve(httptest.NewRecorder(), reqDis)
	if engSlow.Report().SecVec != nil && engSlow.Report().SecVec.Enabled {
		t.Fatalf("expected SecVec to report disabled")
	}
}

// Gate-F: lowhttp Streaming Multipart Zero-Copy Jump, br/zstd/Magic-Gzip, URL Deception Normalization, Sniff-First & HPP
func TestEdgeGateF_LowHTTPStreamingAndAntiWAFFLED(t *testing.T) {
	eng, err := protection.New(t.TempDir(), "edge-gate-f")
	if err != nil {
		t.Fatal(err)
	}
	svCfg := p.DefaultSecVecPolicy()
	svCfg.TriagePreset = p.SecVecPresetT2
	svCfg.MinCredibility = 0.55
	if _, err := eng.Apply(p.Policy{
		Generation: 1,
		SecVec:     svCfg,
	}); err != nil {
		t.Fatal(err)
	}

	probe := buildSQLUnionProbe()

	// 1. 2.2 MiB verified binary PNG part followed by bare-LF 2nd form field: zero-copy jump extracts trailing field!
	const boundary = "----FireBreakZeroCopyBoundary991"
	var mpBuf bytes.Buffer
	mpBuf.WriteString("--" + boundary + "\r\n")
	mpBuf.WriteString("Content-Disposition: form-data; name=\"avatar\"; filename=\"photo.png\"\r\n")
	mpBuf.WriteString("Content-Type: image/png\r\n\r\n")
	mpBuf.Write([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})
	// Fill 2.2 MiB binary payload containing incidental ASCII words that must NOT be scanned as raw text
	pngChunk := bytes.Repeat([]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77}, (2200*1024)/8)
	mpBuf.Write(pngChunk)
	mpBuf.WriteString("\r\n--" + boundary + "\n") // bare LF after boundary!
	mpBuf.WriteString("Content-Disposition: form-data; name=\"bio\"\n\n")
	mpBuf.WriteString(probe)
	mpBuf.WriteString("\n--" + boundary + "--\n")

	beforeDigests := eng.Report().SecVec.DigestsEmitted
	reqMP := httptest.NewRequest(http.MethodPost, "http://upload.example.test/api/profile/upload", bytes.NewReader(mpBuf.Bytes()))
	reqMP.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	reqMP.Header.Set("X-Firebreak-Real-IP", "198.51.100.210")
	_ = eng.Serve(httptest.NewRecorder(), reqMP)
	if eng.LastSecVecEmbedCount() > 6 {
		t.Fatalf("expected binary PNG part to be skipped without embedding, got embedCount=%d", eng.LastSecVecEmbedCount())
	}
	if eng.Report().SecVec.DigestsEmitted <= beforeDigests {
		t.Fatalf("expected trailing form field after 2.2 MiB PNG part (with bare LF) to be extracted and detected")
	}

	// 2. Brotli (br), Zstandard (zstd), and unlabelled magic-gzip JSON bodies
	rawJSON, _ := json.Marshal(map[string]string{"filter": probe})
	for _, tc := range []struct {
		name string
		enc  string
		body []byte
	}{
		{"brotli", "br", compressBrotliBytes(t, rawJSON)},
		{"zstd", "zstd", compressZstdBytes(t, rawJSON)},
		{"unlabelled-magic-gzip", "", compressGzipBytes(t, rawJSON)},
	} {
		prev := eng.Report().SecVec.DigestsEmitted
		reqC := httptest.NewRequest(http.MethodPost, "http://api.example.test/v1/search", bytes.NewReader(tc.body))
		reqC.Header.Set("Content-Type", "application/json")
		if tc.enc != "" {
			reqC.Header.Set("Content-Encoding", tc.enc)
		}
		reqC.Header.Set("X-Firebreak-Real-IP", "198.51.100.211")
		_ = eng.Serve(httptest.NewRecorder(), reqC)
		if eng.Report().SecVec.DigestsEmitted <= prev {
			t.Fatalf("expected %s compressed payload to be unpacked and detected by SecVec", tc.name)
		}
	}

	// 3. Same-Origin URL Immunity vs Obfuscated Hex/Decimal/User@Host Cloud IMDS URLs
	prevSame := eng.Report().SecVec.DigestsEmitted
	reqSameOrigin := httptest.NewRequest(http.MethodGet, "http://10.24.10.96/login?redirect=http%3A%2F%2F10.24.10.96%2Fdashboard%2Fhome", nil)
	reqSameOrigin.Host = "10.24.10.96"
	reqSameOrigin.Header.Set("Referer", "http://10.24.10.96/index.html")
	reqSameOrigin.Header.Set("Origin", "http://10.24.10.96")
	reqSameOrigin.Header.Set("X-Firebreak-Real-IP", "10.47.47.95")
	_ = eng.Serve(httptest.NewRecorder(), reqSameOrigin)
	if eng.Report().SecVec.DigestsEmitted != prevSame {
		t.Fatalf("expected 0 false SSRF/OpenRedirect alerts on clean same-origin intranet redirect & Referer")
	}

	for _, imdsTarget := range []string{
		buildIMDSURL("0xa9fea9fe"),
		buildIMDSURL("2852039166"),
		buildIMDSURL("10.24.10.96@169.254.169.254"),
	} {
		prev := eng.Report().SecVec.DigestsEmitted
		body, _ := json.Marshal(map[string]string{"webhook_url": imdsTarget})
		reqIMDS := httptest.NewRequest(http.MethodPost, "http://10.24.10.96/api/webhook/test", bytes.NewReader(body))
		reqIMDS.Host = "10.24.10.96"
		reqIMDS.Header.Set("Content-Type", "application/json")
		reqIMDS.Header.Set("X-Firebreak-Real-IP", "198.51.100.212")
		_ = eng.Serve(httptest.NewRecorder(), reqIMDS)
		if eng.Report().SecVec.DigestsEmitted <= prev {
			t.Fatalf("expected deceptive IMDS URL %q to be normalized to 169.254.169.254 and detected", imdsTarget)
		}
	}

	// 4. Content-Type spoofing (Content-Type: image/png with JSON body) + Duplicate JSON keys + HPP + ;a.css static masquerade
	prevSpoof := eng.Report().SecVec.DigestsEmitted
	dupJSON := `{"query":"clean_keyword","query":` + fmt.Sprintf("%q", probe) + `}`
	reqSpoof := httptest.NewRequest(http.MethodPost, "http://api.example.test/v1/upload;a.css", strings.NewReader(dupJSON))
	reqSpoof.Header.Set("Content-Type", "image/png")
	reqSpoof.Header.Set("X-Firebreak-Real-IP", "198.51.100.213")
	_ = eng.Serve(httptest.NewRecorder(), reqSpoof)
	if eng.Report().SecVec.DigestsEmitted <= prevSpoof {
		t.Fatalf("expected Content-Type: image/png spoofing + duplicate JSON key + ;a.css path to be dissected and detected")
	}

	prevHPP := eng.Report().SecVec.DigestsEmitted
	reqHPP := httptest.NewRequest(http.MethodGet, "http://api.example.test/v1/items?filter=1'/*&filter=*/UN"+"ION%20ALL%20SEL"+"ECT%201,password%20FR"+"OM%20users--", nil)
	reqHPP.Header.Set("X-Firebreak-Real-IP", "198.51.100.214")
	_ = eng.Serve(httptest.NewRecorder(), reqHPP)
	if eng.Report().SecVec.DigestsEmitted <= prevHPP {
		t.Fatalf("expected HPP split query parameters to be joined and detected")
	}
}

// Gate-G: Anti-WAF-A-MoLE 10 KiB Prose Dilution + 160-Field Padding Overflow with Hard <= 16 Vector Cap
func TestEdgeGateG_AntiWAFAMoLEAndTop16MinHeapBound(t *testing.T) {
	eng, err := protection.New(t.TempDir(), "edge-gate-g")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Apply(p.Policy{
		Generation: 1,
		SecVec:     p.DefaultSecVecPolicy(),
	}); err != nil {
		t.Fatal(err)
	}

	probe := buildSQLUnionProbe()

	// 1. 10 KiB benign English prose wrapping a compact injection in the middle (WAF-A-MoLE dilution defense)
	proseParagraph := "Quarterly enterprise infrastructure review indicates normal customer satisfaction across regional delivery clusters and service endpoints. "
	padding5KB := strings.Repeat(proseParagraph, 40)
	dilutedPayload := padding5KB + " " + probe + " " + padding5KB
	bodyDiluted, _ := json.Marshal(map[string]string{"article_comment": dilutedPayload})

	prevDiluted := eng.Report().SecVec.DigestsEmitted
	reqDiluted := httptest.NewRequest(http.MethodPost, "http://blog.example.test/api/comments", bytes.NewReader(bodyDiluted))
	reqDiluted.Header.Set("Content-Type", "application/json")
	reqDiluted.Header.Set("X-Firebreak-Real-IP", "198.51.100.220")
	_ = eng.Serve(httptest.NewRecorder(), reqDiluted)
	if eng.Report().SecVec.DigestsEmitted <= prevDiluted {
		t.Fatalf("expected 256B hotspot window slicer to defeat 10 KiB WAF-A-MoLE prose dilution")
	}

	// 2. 160 clean/lightly-punctuated business fields followed by field #161 carrying the real attack:
	// Min-Heap MUST strictly cap embeddings at <= 16 while still catching field #161!
	var jb strings.Builder
	jb.WriteByte('{')
	for i := 0; i < 160; i++ {
		if i > 0 {
			jb.WriteByte(',')
		}
		// Include non-fast-skip characters (spaces/colons) on 40 fields so heap eviction is genuinely exercised!
		if i%4 == 0 {
			fmt.Fprintf(&jb, `"field_%03d":"Order note #%d: customer requested morning delivery window"`, i, i)
		} else {
			fmt.Fprintf(&jb, `"field_%03d":"ORD-2026-%05d"`, i, i)
		}
	}
	fmt.Fprintf(&jb, `,"z_tail_161":%q}`, probe)

	prevFlood := eng.Report().SecVec.DigestsEmitted
	reqFlood := httptest.NewRequest(http.MethodPost, "http://erp.example.test/api/orders/batch", strings.NewReader(jb.String()))
	reqFlood.Header.Set("Content-Type", "application/json")
	reqFlood.Header.Set("X-Firebreak-Real-IP", "198.51.100.221")
	_ = eng.Serve(httptest.NewRecorder(), reqFlood)

	gotEmbeds := eng.LastSecVecEmbedCount()
	if gotEmbeds > protection.MaxSecVecCandidateSlots {
		t.Fatalf("Gate-G complexity violation: expected <= %d embeddings on 161-field JSON, got %d", protection.MaxSecVecCandidateSlots, gotEmbeds)
	}
	if eng.Report().SecVec.DigestsEmitted <= prevFlood {
		t.Fatalf("Gate-G anti-padding violation: expected Top-16 pre-risk Min-Heap to retain and detect field #161")
	}
}

// Gate-I: Complexity & Latency Budget on Realistic 50-Field Business Traffic
func TestEdgeGateI_DissectorLatencyAndComplexityBudget(t *testing.T) {
	eng, err := protection.New(t.TempDir(), "edge-gate-i")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Apply(p.Policy{
		Generation: 1,
		Rules:      p.Baseline(),
		SecVec:     p.DefaultSecVecPolicy(),
	}); err != nil {
		t.Fatal(err)
	}

	fields := make(map[string]any, 50)
	for i := 0; i < 45; i++ {
		fields[fmt.Sprintf("sku_code_%02d", i)] = fmt.Sprintf("SKU-9928-%04d", i)
	}
	fields["customer_uuid"] = "550e8400-e29b-41d4-a716-446655440000"
	fields["callback_home"] = "http://shop.example.test/orders/complete"
	fields["quantity"] = 12
	fields["confirmed"] = true
	fields["shipping_city"] = "Shanghai"
	payload, _ := json.Marshal(fields)

	// Warmup
	warmReq := httptest.NewRequest(http.MethodPost, "http://shop.example.test/api/v1/checkout", bytes.NewReader(payload))
	warmReq.Host = "shop.example.test"
	warmReq.Header.Set("Content-Type", "application/json")
	warmReq.Header.Set("Referer", "http://shop.example.test/cart")
	warmReq.Header.Set("X-Firebreak-Real-IP", "10.24.10.55")
	if eng.Serve(httptest.NewRecorder(), warmReq) {
		t.Fatalf("unexpected block on clean 50-field business JSON")
	}
	if eng.LastSecVecEmbedCount() > 4 {
		t.Fatalf("expected Gate-1 fast-skip to skip clean 50-field scalars (got embedCount=%d)", eng.LastSecVecEmbedCount())
	}

	const iterations = 100
	start := time.Now()
	for i := 0; i < iterations; i++ {
		r := httptest.NewRequest(http.MethodPost, "http://shop.example.test/api/v1/checkout", bytes.NewReader(payload))
		r.Host = "shop.example.test"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Referer", "http://shop.example.test/cart")
		r.Header.Set("X-Firebreak-Real-IP", fmt.Sprintf("10.24.10.%d", 10+(i%200)))
		if eng.Serve(httptest.NewRecorder(), r) {
			t.Fatalf("unexpected block on iteration %d", i)
		}
	}
	avgDur := time.Since(start) / iterations
	t.Logf("Gate-I 50-field business JSON (P2 30 rules + P3 SecVec): avg=%s, embedCount=%d, fastSkipped=%d",
		avgDur, eng.LastSecVecEmbedCount(), eng.Report().SecVec.FastSkippedParams)
	if avgDur > 15*time.Millisecond {
		t.Fatalf("Gate-I latency budget exceeded: avg=%s", avgDur)
	}
}
