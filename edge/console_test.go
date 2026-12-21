package edge

import (
	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/engine"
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
	a, err := open(dir, e)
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
