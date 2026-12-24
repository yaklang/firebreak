// Package admission manages transactional, domain-scoped Nginx traffic admission.
package admission

import (
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yaklang/firebreak/discovery"
	protection "github.com/yaklang/firebreak/engine"
	"github.com/yaklang/firebreak/internal/netguard"
)

type Inventory interface {
	LocalReport(context.Context) (*discovery.Report, error)
}
type Command struct {
	ProtectionMode string   `json:"protectionMode,omitempty"`
	Action         string   `json:"action"`
	Domain         string   `json:"domain,omitempty"`
	SiteIDs        []string `json:"siteIds,omitempty"`
	PlanID         string   `json:"planId,omitempty"`
}
type Check struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}
type File struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}
type Entry struct {
	Address      string   `json:"address"`
	Port         int      `json:"port"`
	TLS          bool     `json:"tls"`
	Transport    string   `json:"transport,omitempty"`
	BackendPort  int      `json:"backendPort"`
	Certificates []string `json:"-"`
}
type Plan struct {
	Observation    string    `json:"observation,omitempty"`
	ProtectionMode string    `json:"protectionMode"`
	ID             string    `json:"id"`
	Domain         string    `json:"domain"`
	Scope          string    `json:"scope"`
	SiteIDs        []string  `json:"siteIds"`
	State          string    `json:"state"`
	EdgePort       int       `json:"edgePort"`
	Entries        []Entry   `json:"entries"`
	Files          []File    `json:"files"`
	Checks         []Check   `json:"checks"`
	Error          string    `json:"error,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
	Requests       uint64    `json:"requests"`
	Protection     string    `json:"protection"`
}
type sourceFile struct {
	Content string
	Mode    uint32
}
type includeSet struct {
	Pattern string
	Matches []string
}
type record struct {
	LogToken             string
	logSocket            *net.UDPConn
	logProbes            sync.Map
	logDropped           atomic.Uint64
	logTruncated         atomic.Uint64
	shadow               bool
	observe              atomic.Bool
	Plan                 Plan
	DependsOn            []string
	Original             map[string]sourceFile
	Candidate            map[string]string
	Root, Prefix, Binary string
	PIDFile              string
	MasterPID            int32
	Includes             []includeSet
	Certs                map[int][]string
	listener             net.Listener
	server               *http.Server
	reservations         []net.Listener
	requests             atomic.Uint64
	blocked              atomic.Uint64
}

// Run executes a locally selected Nginx executable, never a command from Core.
type Run func(context.Context, string, ...string) (string, error)
type Options struct {
	// Optional metadata tap for the embedded local console, after proxy trust resolution.
	LocalAccess func(site, clientIP string)
	// Optional explicit local IP rules. Applies after trusted peer resolution.
	LocalIPPolicy func(site, clientIP string) (deny, allow bool)
	// Optional reserved route owned by an embedded local console.
	LocalWantsEntry func(planID, path string) bool
	LocalEntry      func(planID, clientIP string, response *http.Response)
	LocalDecoy      func(planID, clientIP string, w http.ResponseWriter, r *http.Request) bool
	ObserveOnly     bool
	Protection      *protection.Engine
	Admission       netguard.Options
	Directory       string
	Inventory       Inventory
	Run             Run
	Binary, Prefix  string
}
