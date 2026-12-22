// Package discovery inventories local web entry points without modifying them.
// Configuration, OS observations and optional HTTP probes are separate evidence.
package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const SchemaVersion = "firebreak.discovery/v1"

type Source struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Source   Source `json:"source,omitempty"`
}

type ConfigFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type Process struct {
	DetectedEngine string `json:"-"`
	PID            int32  `json:"pid"`
	ParentPID      int32  `json:"parentPid"`
	Name           string `json:"name"`
	Executable     string `json:"executable,omitempty"`
	// Arguments are used only for locating configuration; never serialized.
	Args             []string `json:"-"`
	WorkingDirectory string   `json:"-"`
}

type Probe struct {
	State       string `json:"state"` // http, not_confirmed, not_probed
	Scheme      string `json:"scheme,omitempty"`
	StatusCode  int    `json:"statusCode,omitempty"`
	Server      string `json:"server,omitempty"`
	TLSVerified bool   `json:"tlsVerified"`
}

type Listener struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	PID      int32  `json:"pid"`
	Process  string `json:"process,omitempty"`
	Exposure string `json:"exposure"` // loopback, all_interfaces, interface
	Probe    Probe  `json:"probe"`
}

type Binding struct {
	// A generic wildcard in Apache/Caddy is not an explicit IPv4-only bind.
	// This describes configuration intent, not proof that a socket is dual-stack.
	AnyAddressFamily bool   `json:"anyAddressFamily,omitempty"`
	Transport        string `json:"transport"`
	Address          string `json:"address"`
	Port             int    `json:"port,omitempty"`
	Socket           string `json:"socket,omitempty"`
	TLS              bool   `json:"tls"`
	Default          bool   `json:"default"`
	Source           Source `json:"source"`
}

type Route struct {
	Origins   []Origin   `json:"origins,omitempty"`
	TLS       *TLSConfig `json:"tls,omitempty"`
	Match     string     `json:"match"`
	Kind      string     `json:"kind"`
	Target    string     `json:"target"`
	Endpoints []string   `json:"endpoints,omitempty"`
	Source    Source     `json:"source"`
}

type Site struct {
	ManagedRole         string          `json:"managedRole,omitempty"`
	ManagedPlanID       string          `json:"managedPlanId,omitempty"`
	Domains             []DomainPattern `json:"domains,omitempty"`
	TLSConfigurations   []TLSConfig     `json:"tlsConfigurations,omitempty"`
	HTTPSettings        []ConfigSetting `json:"httpSettings,omitempty"`
	ID                  string          `json:"id"`
	ServerID            string          `json:"serverId,omitempty"`
	Kind                string          `json:"kind"` // website or service
	Engine              string          `json:"engine"`
	Names               []string        `json:"names"`
	Bindings            []Binding       `json:"bindings"`
	DocumentRoot        string          `json:"documentRoot,omitempty"`
	CertificateFiles    []string        `json:"certificateFiles,omitempty"`
	CertificateKeyFiles []string        `json:"certificateKeyFiles,omitempty"`
	Routes              []Route         `json:"routes"`
	Conditions          []string        `json:"conditions,omitempty"`
	Runtime             string          `json:"runtime"` // not_checked, not_observed, listener_observed, conditional
	ObservedPIDs        []int32         `json:"observedPids,omitempty"`
	Source              Source          `json:"source"`
}

type Server struct {
	ID          string       `json:"id"`
	Engine      string       `json:"engine"`
	ConfigPath  string       `json:"configPath,omitempty"`
	Processes   []Process    `json:"processes"`
	ConfigFiles []ConfigFile `json:"configFiles"`
	State       string       `json:"state"` // configured, process_observed, config_unavailable
	Category    string       `json:"category,omitempty"`
	Detection   string       `json:"detection,omitempty"`
}

// Service describes the service manager's observation, never an inferred state
// from a file. Arguments are private because they can contain credentials.
type Service struct {
	SubState           string   `json:"subState,omitempty"`
	LoadState          string   `json:"loadState,omitempty"`
	Result             string   `json:"result,omitempty"`
	ReloadResult       string   `json:"reloadResult,omitempty"`
	DropInPaths        []string `json:"dropInPaths,omitempty"`
	NeedDaemonReload   bool     `json:"needDaemonReload,omitempty"`
	ConfigPath         string   `json:"configPath,omitempty"`
	RunningConfigPath  string   `json:"runningConfigPath,omitempty"`
	ConfigurationState string   `json:"configurationState,omitempty"`
	ObservationState   string   `json:"observationState,omitempty"`
	ConfigPrefix       string   `json:"-"`
	WorkingDirectory   string   `json:"-"`
	RootDirectory      string   `json:"-"`
	RootImage          string   `json:"-"`
	Name               string   `json:"name"`
	Manager            string   `json:"manager"`
	State              string   `json:"state"`
	StartMode          string   `json:"startMode,omitempty"`
	PID                int32    `json:"pid,omitempty"`
	Executable         string   `json:"executable,omitempty"`
	Engine             string   `json:"engine,omitempty"`
	Source             Source   `json:"source,omitempty"`
	Args               []string `json:"-"`
}

type Artifact struct {
	Kind   string `json:"kind"`
	Engine string `json:"engine,omitempty"`
	Path   string `json:"path"`
	State  string `json:"state"` // candidate; does not establish a running server
}

type ScanCoverage struct {
	Roots              []string `json:"roots"`
	Entries            int      `json:"entries"`
	Candidates         int      `json:"candidates"`
	SkippedDirectories int      `json:"skippedDirectories"`
	SkippedSymlinks    int      `json:"skippedSymlinks"`
	DepthLimited       int      `json:"depthLimited"`
	Truncated          bool     `json:"truncated"`
	State              string   `json:"state"`
}

type Report struct {
	SchemaVersion string    `json:"schemaVersion"`
	ID            string    `json:"id"`
	ObservedAt    time.Time `json:"observedAt"`
	State         string    `json:"state"`
	WebsiteState  string    `json:"websiteState,omitempty"`
	Host          struct {
		Name         string   `json:"name"`
		Addresses    []string `json:"addresses,omitempty"`
		OS           string   `json:"os"`
		Architecture string   `json:"architecture"`
	} `json:"host"`
	RuntimeCollected bool         `json:"runtimeCollected"`
	Servers          []Server     `json:"servers"`
	Sites            []Site       `json:"sites"`
	Listeners        []Listener   `json:"listeners"`
	Findings         []Finding    `json:"findings"`
	Services         []Service    `json:"services"`
	ServicesState    string       `json:"servicesState"`
	Artifacts        []Artifact   `json:"artifacts"`
	Scan             ScanCoverage `json:"scan"`
	Containers       []Container  `json:"containers"`
	ContainersState  string       `json:"containersState"`
}

type ContainerPort struct {
	Address       string `json:"address"`
	HostPort      int    `json:"hostPort,omitempty"`
	ContainerPort int    `json:"containerPort"`
	Transport     string `json:"transport"`
}

type Container struct {
	ID         string          `json:"id"`
	Names      []string        `json:"names"`
	Image      string          `json:"image"`
	EngineHint string          `json:"engineHint,omitempty"` // image hint, not process proof
	State      string          `json:"state"`
	Endpoint   string          `json:"endpoint"`
	Ports      []ContainerPort `json:"ports"`
}

type Snapshot struct {
	Processes       []Process
	Listeners       []Listener
	Findings        []Finding
	Complete        bool
	Services        []Service
	ServicesState   string
	Containers      []Container
	ContainersState string
}

type Collector interface {
	Collect(context.Context) (Snapshot, error)
}

type ConfigInput struct {
	Engine    string
	Path      string
	Prefix    string
	Processes []Process
}

type Options struct {
	// Root maps absolute Unix config paths into an offline filesystem snapshot.
	// It also confines include/symlink traversal to that directory.
	Root              string
	Configs           []ConfigInput
	NoRuntime         bool
	ProbeHTTP         bool
	ProbeTimeout      time.Duration
	MaxProbes         int
	Collector         Collector
	MaxFiles          int
	MaxFileBytes      int64
	MaxTotalBytes     int64
	MaxDepth          int
	MaxIncludeEntries int
	NoServices        bool
	NoContainers      bool
	NoScan            bool
	ScanDirs          []string
	ScanDepth         int
	ScanMaxEntries    int
	ScanMaxConfigs    int
	budget            *readBudget
}

func stableID(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:12])
}

func newSite(engine, server string, source Source) Site {
	return Site{ID: stableID(server, source.File, fmt.Sprint(source.Line)), ServerID: server,
		Kind: "website", Engine: engine, Names: []string{}, Bindings: []Binding{}, Routes: []Route{},
		Runtime: "not_checked", Source: source}
}

func defaults(o Options) Options {
	if o.MaxIncludeEntries <= 0 {
		o.MaxIncludeEntries = 10000
	}
	if o.ScanDepth <= 0 {
		o.ScanDepth = 5
	}
	if o.ScanMaxEntries <= 0 {
		o.ScanMaxEntries = 10000
	}
	if o.ScanMaxConfigs <= 0 {
		o.ScanMaxConfigs = 256
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = 512
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = 2 << 20
	}
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = 16 << 20
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = 32
	}
	if o.ProbeTimeout <= 0 {
		o.ProbeTimeout = time.Second
	}
	if o.MaxProbes <= 0 {
		o.MaxProbes = 128
	}
	return o
}
