package engine

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Observations copy only bytes consumed by the upstream transport. They never
// pre-read, close, decode or reject the original stream. Eight bounded workers
// are independent of the enforcing engine's admission slots.
const ObservationBodyLimit = 64 << 10

type observationBody struct {
	io.ReadCloser
	mu        sync.Mutex
	body      []byte
	truncated bool
	eof       bool
	readError bool
	onDone    func()
}

func (b *observationBody) Read(dst []byte) (int, error) {
	n, err := b.ReadCloser.Read(dst)
	if n > 0 || err != nil {
		func() {
			defer func() { _ = recover() }()
			b.mu.Lock()
			defer b.mu.Unlock()
			b.eof = b.eof || err == io.EOF
			b.readError = b.readError || (err != nil && err != io.EOF)
			left := ObservationBodyLimit - len(b.body)
			take := n
			if take > left {
				take = left
				b.truncated = true
			}
			if take > 0 {
				b.body = append(b.body, dst[:take]...)
			}
		}()
	}
	if err != nil && b.onDone != nil {
		b.onDone()
	}
	return n, err
}

func (b *observationBody) Close() error {
	err := b.ReadCloser.Close()
	if b.onDone != nil {
		b.onDone()
	}
	return err
}

// BeginObservation returns a completion hook which schedules inspection after
// forwarding. A busy or failed observation cannot affect the client response.
func (e *Engine) BeginObservation(r *http.Request, outcome ...func(bool)) func() {
	return e.BeginObservationDetailed(r, func(result ObservationResult) {
		for _, notify := range outcome {
			if notify != nil {
				func() {
					defer func() {
						if recover() != nil {
							e.observationErrors.Add(1)
							e.recoveredPanics.Add(1)
						}
					}()
					notify(result.WouldBlock)
				}()
			}
		}
	})
}

type ObservationResult struct {
	WouldBlock  bool
	Matched     bool
	ReportedHit bool
	SecVecHit   bool
	Complete    bool
}

// BeginObservationDetailed also reports whether the inspected input was complete.
// A partial sample can produce a match, but it cannot establish a clean request.
func (e *Engine) BeginObservationDetailed(r *http.Request, onResult func(ObservationResult)) func() {
	if e == nil || r == nil {
		return func() {}
	}
	if e.memMonitor != nil && e.memMonitor.underPressure(time.Now().UnixNano()) {
		e.observationSkipped.Add(1)
		return func() {}
	}
	excluded := e.excepted(r)
	if excluded {
		e.exceptionActivity.add(r.Host)
		if rc := RequestContextFrom(r.Context()); rc != nil {
			rc.BodyExcluded = true
		}
	}
	select {
	case e.observationSlots <- struct{}{}:
	default:
		e.observationSkipped.Add(1)
		return func() {}
	}
	snapshot := r.Clone(context.Background())
	var tap *observationBody
	if excluded {
		snapshot = snapshot.WithContext(context.WithValue(snapshot.Context(), exceptionContextKey{}, true))
		snapshot.Body = http.NoBody
	}
	if !excluded && r.Body != nil && r.Body != http.NoBody {
		tap = &observationBody{ReadCloser: r.Body}
		r.Body = tap
	}
	var once sync.Once
	finish := func() {
		once.Do(func() {
			var data []byte
			truncated := false
			inputComplete := true
			if tap != nil {
				tap.mu.Lock()
				data = append([]byte(nil), tap.body...)
				truncated = tap.truncated
				readToEnd := tap.eof
				if snapshot.ContentLength > 0 {
					readToEnd = int64(len(data)) == snapshot.ContentLength
				}
				inputComplete = !tap.readError && readToEnd
				tap.mu.Unlock()
			}

			go func() {
				defer func() {
					if recover() != nil {
						e.observationErrors.Add(1)
						e.recoveredPanics.Add(1)
					}
					<-e.observationSlots
				}()
				encoding := strings.ToLower(strings.TrimSpace(snapshot.Header.Get("Content-Encoding")))
				var reader io.ReadCloser
				var decodeErr error
				if excluded {
					encoding = ""
				}
				switch encoding {
				case "", "identity":
				case "gzip":
					decoded, err := gzip.NewReader(bytes.NewReader(data))
					decodeErr = err
					if err == nil {
						reader = decoded
					}
				case "deflate":
					reader, decodeErr = zlib.NewReader(bytes.NewReader(data))
				default:
					decodeErr = io.ErrUnexpectedEOF
				}
				if decodeErr == nil && reader != nil {
					data, decodeErr = io.ReadAll(io.LimitReader(reader, ObservationBodyLimit+1))
					_ = reader.Close()
					if len(data) > ObservationBodyLimit {
						data = data[:ObservationBodyLimit]
						truncated = true
					}
				}
				if decodeErr != nil {
					data = nil
					e.observationErrors.Add(1)
				}
				snapshot.Header.Del("Content-Encoding")
				snapshot.ContentLength = int64(len(data))
				if len(data) == 0 {
					snapshot.Body = http.NoBody
				} else {
					snapshot.Body = io.NopCloser(bytes.NewReader(data))
				}
				if truncated {
					e.observationTruncated.Add(1)
				}
				writer := &observationWriter{header: make(http.Header)}
				handled := e.serve(writer, snapshot, true)
				failed := (handled || writer.status >= 400) && !writer.blocked
				if failed {
					e.observationErrors.Add(1)
				}
				if onResult != nil {
					func() {
						defer func() {
							if recover() != nil {
								e.observationErrors.Add(1)
								e.recoveredPanics.Add(1)
							}
						}()
						onResult(ObservationResult{
							WouldBlock:  writer.blocked,
							Matched:     writer.blocked || writer.matched,
							ReportedHit: writer.reportedHit,
							SecVecHit:   writer.secvecHit,
							Complete:    inputComplete && !truncated && decodeErr == nil && !failed && !writer.incomplete,
						})
					}()
				}
			}()
		})
	}
	if tap != nil {
		tap.onDone = finish
	}
	if r.Body == nil || r.Body == http.NoBody {
		finish()
	}
	return finish
}

type observationWriter struct {
	header      http.Header
	status      int
	blocked     bool
	matched     bool
	reportedHit bool
	secvecHit   bool
	incomplete  bool
}

func (w *observationWriter) FirebreakSecVecHit()              { w.secvecHit = true }
func (w *observationWriter) FirebreakMatched()                { w.matched = true }
func (w *observationWriter) FirebreakReportedHit()            { w.reportedHit = true; w.matched = true }
func (w *observationWriter) FirebreakDecision(string, string) { w.blocked = true; w.matched = true }
func (w *observationWriter) Header() http.Header              { return w.header }
func (w *observationWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}
func (w *observationWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = 200
	}
	return len(data), nil
}
