package edge

import (
	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/engine"
	"github.com/yaklang/firebreak/policy"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLocalEngineJournalAndDetach(t *testing.T) {
	e, err := engine.NewLocal()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	a, err := OpenWithEngine(dir, e)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer origin.Close()
	cfg := contracts.Policy{Site: "local.test", Mode: "waf", Origin: origin.URL}
	if err = a.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/?q=../../etc/passwd", nil)
	r.Host = cfg.Site
	visits := make(chan [2]string, 1)
	hits := make(chan policy.Sample, 1)
	packetIDs := make(chan string, 1)
	verdictIDs := make(chan string, 1)
	e.SetLocalSecVecPacketSink(func(id string, wire []byte, _ policy.SecVecCapture) {
		if len(wire) > 0 {
			select {
			case packetIDs <- id:
			default:
			}
		}
	})
	defer e.SetLocalSecVecPacketSink(nil)
	a.SetLocalObserver(func(site, ip string) {
		select {
		case visits <- [2]string{site, ip}:
		default:
		}
	}, func(s policy.Sample, _, _ string, e contracts.Event) {
		if e.Kind == "detection" && e.ID != "" {
			if e.Result.Semantic != nil {
				select {
				case verdictIDs <- e.ID:
				default:
				}
			}
			select {
			case hits <- s:
			default:
			}
		}
	})
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, r)
	if rec.Code != 204 {
		t.Fatal(rec.Code)
	}
	for i := 0; i < 100 && a.Status().Stats.Hits == 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if a.Status().Stats.Hits == 0 {
		t.Fatal("missing local matches")
	}
	select {
	case v := <-visits:
		if v != [2]string{cfg.Site, "192.0.2.1"} {
			t.Fatal("unexpected local peer")
		}
	default:
		t.Fatal("missing gateway observation")
	}
	select {
	case sample := <-hits:
		if sample.Host != cfg.Site || sample.IP != "192.0.2.1" || sample.Path != "/" || sample.Method != "GET" || sample.RawRequest != "" || sample.Body != "" || sample.Query != "" {
			t.Fatal("incorrect local metadata or request contents leaked")
		}
	case <-time.After(time.Second):
		t.Fatal("missing local detection")
	}
	if policy.SecVecHTTPEnabled {
		select {
		case id := <-verdictIDs:
			select {
			case packetID := <-packetIDs:
				if packetID != id {
					t.Fatal("wrong semantic packet association")
				}
			default:
				t.Fatal("missing local packet")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing semantic event")
		}
	}
	a.SetLocalObserver(nil, nil)
	if a.Detach(0) != ErrConflict {
		t.Fatal("stale revision accepted")
	}
	if err = a.Detach(1); err != nil {
		t.Fatal(err)
	}
	if err = a.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	events, err := b.Recent()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, ev := range events {
		if ev.Kind == "detection" {
			found = true
			if ev.Result.Action != "observe" {
				t.Fatalf("unexpected action %q", ev.Result.Action)
			}
		}
	}
	if !found {
		t.Fatal("no persisted detection")
	}
	if b.Current().Site != "" || b.Current().Revision != 2 || b.Apply(cfg) != ErrConflict {
		t.Fatal(b.Current())
	}
	cfg.Revision = 2
	if err = b.Apply(cfg); err != nil {
		t.Fatal(err)
	}
}
