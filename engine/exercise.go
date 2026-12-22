package engine

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	p "github.com/yaklang/firebreak/policy"
)

const MaxExerciseRequests = 32

type ExerciseOriginResponse struct {
	Status    int         `json:"status"`
	Headers   http.Header `json:"headers,omitempty"`
	Body      string      `json:"body,omitempty"`
	LatencyMS int         `json:"latencyMs,omitempty"`
}

type ExerciseResult struct {
	Status   int               `json:"status"`
	Headers  http.Header       `json:"headers,omitempty"`
	Body     string            `json:"body,omitempty"`
	Matches  []p.Match         `json:"matches,omitempty"`
	Evidence []*p.HTTPEvidence `json:"evidence,omitempty"`
}

// Exercise runs a fixture against one isolated copy of the installed policy.
// It uses the production request/observation paths and a synthetic HTTP 200 origin.
func (e *Engine) Exercise(ctx context.Context, sample p.Sample, repeats int, observe bool) (int, []p.Match, error) {
	res, err := e.ExerciseHTTP(ctx, sample, nil, repeats, observe)
	if err != nil {
		return 0, nil, err
	}
	return res.Status, res.Matches, nil
}

// ExerciseHTTP runs a full Request + Origin Response fixture against an isolated
// copy of the installed policy so Request-Only, Dual, Response-Only, Sanitize,
// Multipart, and Frequency rules can be verified deterministically without network I/O.
func (e *Engine) ExerciseHTTP(ctx context.Context, sample p.Sample, origin *ExerciseOriginResponse, repeats int, observe bool) (ExerciseResult, error) {
	if sample.RawRequest != "" {
		parsed, err := p.ParseRawHTTPPacket([]byte(sample.RawRequest))
		if err != nil {
			return ExerciseResult{}, err
		}
		if sample.IP != "" {
			parsed.IP = sample.IP
		}
		sample = parsed
	}
	if repeats < 1 || repeats > MaxExerciseRequests || !strings.HasPrefix(sample.Path, "/") {
		return ExerciseResult{}, errors.New("invalid local HTTP fixture")
	}
	test, err := newEngine("", "development", Options{MaxConcurrency: 1, QueueTimeout: -1, ObservationSlots: repeats})
	if err != nil {
		return ExerciseResult{}, err
	}
	if snap := e.snapshot.Load(); snap != nil {
		cloned := make([]compiled, len(snap.compiled))
		for i, item := range snap.compiled {
			item.breaker = &ruleBreaker{}
			cloned[i] = item
		}
		// Do not share live EdgeGuard windows, counters, or the packet sink.
		var runtime *secvecRuntime
		if e.standalone && snap.secvec != nil {
			test.standalone = true
			runtime, err = buildSecVecRuntime(snap.policy.SecVec)
			if err != nil {
				return ExerciseResult{}, err
			}
		}
		test.snapshot.Store(&policySnapshot{
			secvec:      runtime,
			policy:      snap.policy,
			hash:        snap.hash,
			compiled:    cloned,
			prefilter:   snap.prefilter,
			maxRespPeek: snap.maxRespPeek,
		})
	}
	var out ExerciseResult
	out.Status = http.StatusOK
	var events []p.Match
	test.SetMatchSink(func(event p.Match) { events = append(events, event) })

	for range repeats {
		if err := ctx.Err(); err != nil {
			return ExerciseResult{}, err
		}
		events = events[:0]
		request, err := http.NewRequestWithContext(ctx, sample.Method, "http://development.invalid"+sample.Path, strings.NewReader(sample.Body))
		if err != nil {
			return ExerciseResult{}, err
		}
		request.Host = sample.Host
		for name, values := range sample.Headers {
			if strings.EqualFold(name, "Host") || strings.EqualFold(name, "X-Firebreak-Real-IP") || strings.EqualFold(name, "X-Firebreak-Entry") {
				continue
			}
			for _, value := range values {
				request.Header.Add(name, value)
			}
		}
		request.Header.Set("X-Firebreak-Real-IP", sample.IP)

		originLatency := 0
		if origin != nil && origin.LatencyMS > 0 {
			originLatency = origin.LatencyMS
		}
		rc := &RequestContext{
			ExpectResponseHook: true,
			StartedAt:          time.Now().UTC().Add(-time.Duration(originLatency) * time.Millisecond),
			Host:               sample.Host,
			ClientIP:           sample.IP,
			ProtectionMode:     map[bool]string{true: "observe", false: "enforce"}[observe],
		}
		request = request.WithContext(AttachRequestContext(request.Context(), rc))

		response := httptest.NewRecorder()
		if observe {
			done := make(chan struct{})
			// If simulating response-only / dual rules in observe mode, invoke Serve synchronously inside request flow
			// when origin response is supplied, otherwise use standard BeginObservation stream.
			if origin != nil {
				test.serve(response, request, true)
				out.Status = origin.Status
				if out.Status == 0 {
					out.Status = http.StatusOK
				}
				synth := buildSyntheticHTTPResponse(request, origin)
				if err := test.InspectResponse(synth, true); err != nil {
					return ExerciseResult{}, err
				}
				test.FlushPendingEvidence(rc)
				out.Status = synth.StatusCode
				out.Headers = synth.Header.Clone()
				if synth.Body != nil {
					b, _ := io.ReadAll(synth.Body)
					_ = synth.Body.Close()
					out.Body = string(b)
				}
			} else {
				finish := test.BeginObservation(request, func(bool) { close(done) })
				_, _ = io.Copy(io.Discard, request.Body)
				_ = request.Body.Close()
				finish()
				select {
				case <-done:
				case <-ctx.Done():
					return ExerciseResult{}, ctx.Err()
				}
				out.Status = response.Code
			}
		} else {
			handled := test.Serve(response, request)
			out.Status = response.Code
			if handled {
				out.Headers = response.Header().Clone()
				out.Body = response.Body.String()
			} else if origin != nil {
				synth := buildSyntheticHTTPResponse(request, origin)
				if err := test.InspectResponse(synth, false); err != nil {
					return ExerciseResult{}, err
				}
				test.FlushPendingEvidence(rc)
				out.Status = synth.StatusCode
				out.Headers = synth.Header.Clone()
				if synth.Body != nil {
					b, _ := io.ReadAll(synth.Body)
					_ = synth.Body.Close()
					out.Body = string(b)
				}
			} else {
				test.FlushPendingEvidence(rc)
			}
		}
	}
	out.Matches = append([]p.Match(nil), events...)
	for _, evMatch := range out.Matches {
		if len(evMatch.Evidence) > 0 {
			if decoded, err := p.DecodeHTTPEvidence(evMatch.Evidence); err == nil {
				out.Evidence = append(out.Evidence, decoded)
			}
		}
	}
	return out, nil
}

func buildSyntheticHTTPResponse(req *http.Request, origin *ExerciseOriginResponse) *http.Response {
	status := origin.Status
	if status == 0 {
		status = http.StatusOK
	}
	hdr := make(http.Header)
	for k, vals := range origin.Headers {
		for _, v := range vals {
			hdr.Add(k, v)
		}
	}
	if hdr.Get("Content-Type") == "" {
		hdr.Set("Content-Type", "text/html; charset=utf-8")
	}
	return &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(strings.NewReader(origin.Body)),
		ContentLength: int64(len(origin.Body)),
		Request:       req,
	}
}
