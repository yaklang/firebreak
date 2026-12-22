package edge

import (
	"net/http"
	"strings"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/policy"
)

type localObserver struct {
	access    func(site, ip string)
	detection func(policy.Sample, string, string, contracts.Event)
}

// SetLocalObserver attaches optional process-local, nonblocking callbacks for
// a console. They receive a peer address and, on detection, selected metadata.
// No request bodies, headers, queries or packet evidence are passed through.
// The application owns retention. Passing two nil callbacks detaches the tap.
func (a *App) SetLocalObserver(access func(site, ip string), detection func(policy.Sample, string, string, contracts.Event)) {
	if access == nil && detection == nil {
		a.store.observer.Store(nil)
		return
	}
	a.store.observer.Store(&localObserver{access, detection})
}

func (s *store) ObserveRequest(site, ip string) {
	if o := s.observer.Load(); o != nil && o.access != nil {
		o.access(site, ip)
	}
}

func (s *store) ObserveMatch(m policy.Match, event contracts.Event) {
	if o := s.observer.Load(); o != nil && o.detection != nil {
		path, _, _ := strings.Cut(m.Sample.Path, "?")
		o.detection(policy.Sample{Host: m.Sample.Host, IP: m.Sample.IP, Method: m.Sample.Method, Path: path}, m.Engine, m.Reason, event)
	}
}

type localRouting struct {
	access  func(site, ip string) (deny, allow bool)
	isolate func(contracts.Policy, string, http.ResponseWriter, *http.Request) bool
}

// SetLocalRouting binds optional in-process policy hooks on the business
// listener only. An explicit deny precedes isolation, trusted clients still
// reach decoys. The management listener never uses these hooks.
func (a *App) SetLocalRouting(access func(string, string) (bool, bool), isolate func(contracts.Policy, string, http.ResponseWriter, *http.Request) bool) {
	if access == nil && isolate == nil {
		a.store.routing.Store(nil)
		return
	}
	a.store.routing.Store(&localRouting{access, isolate})
}
func (s *store) LocalAccess(site, ip string) (bool, bool) {
	if route := s.routing.Load(); route != nil && route.access != nil {
		return route.access(site, ip)
	}
	return false, false
}
func (s *store) LocalDecoy(c contracts.Policy, ip string, w http.ResponseWriter, r *http.Request) bool {
	route := s.routing.Load()
	return route != nil && route.isolate != nil && route.isolate(c, ip, w, r)
}

type localResponses struct {
	wants func(site, path string) bool
	apply func(site, ip string, response *http.Response)
}

// SetLocalResponses attaches an optional origin-response hook. A nil pair
// restores normal proxying. The observer and inspector see the original bytes.
func (a *App) SetLocalResponses(wants func(string, string) bool, apply func(string, string, *http.Response)) {
	if wants == nil || apply == nil {
		a.store.responses.Store(nil)
		return
	}
	a.store.responses.Store(&localResponses{wants, apply})
}
func (s *store) LocalResponse(site, path, ip string, r *http.Response) bool {
	o := s.responses.Load()
	if o == nil || !o.wants(site, path) {
		return false
	}
	if r != nil {
		o.apply(site, ip, r)
	}
	return true
}
