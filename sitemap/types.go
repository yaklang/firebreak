package sitemap

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	Capability            = "sitemap-learning/v1"
	MaxLearningSites      = 128
	MaxDeltaEndpoints     = 256
	MaxDeltaSegments      = 16
	MaxDeltaParams        = 32
	MaxParamSamples       = 5
	MaxSampleLen          = 128
	MaxPathLen            = 1024
	DefaultMaxEndpoints   = 256
	DefaultSampleRate     = 1.0
	FanoutCollapseTrigger = 24
)

type ParamLocation string

const (
	LocPath      ParamLocation = "path"
	LocMatrix    ParamLocation = "matrix"
	LocMatrixPos ParamLocation = "matrix_pos"
	LocQuery     ParamLocation = "query"
	LocBody      ParamLocation = "body"
)

type ParamType string

const (
	TypeInt         ParamType = "int"
	TypeTimestampS  ParamType = "timestamp_sec"
	TypeTimestampMS ParamType = "timestamp_ms"
	TypeISODatetime ParamType = "iso_datetime"
	TypeDate        ParamType = "date"
	TypeUUID        ParamType = "uuid"
	TypeHash        ParamType = "hash"
	TypeBool        ParamType = "bool"
	TypeDecimal     ParamType = "decimal"
	TypeEnum        ParamType = "enum"
	TypeAlnumID     ParamType = "alnum_id"
	TypeString      ParamType = "string"
)

type LearningSiteConfig struct {
	Enabled      bool       `json:"enabled"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	SampleRate   float64    `json:"sampleRate,omitempty"`
	MaxEndpoints int        `json:"maxEndpoints,omitempty"`
}

type LearningPolicy struct {
	Revision            int64                         `json:"revision"`
	DefaultEnabled      bool                          `json:"defaultEnabled,omitempty"`
	DefaultSampleRate   float64                       `json:"defaultSampleRate,omitempty"`
	DefaultMaxEndpoints int                           `json:"defaultMaxEndpoints,omitempty"`
	Sites               map[string]LearningSiteConfig `json:"sites"`
}

type DeltaParam struct {
	Location   ParamLocation        `json:"location"`
	Name       string               `json:"name"`
	TypeCounts map[ParamType]uint64 `json:"typeCounts"`
	MinLen     int                  `json:"minLen"`
	MaxLen     int                  `json:"maxLen"`
	Samples    []string             `json:"samples,omitempty"`
	Hits       uint64               `json:"hits"`
}

type DeltaSegment struct {
	Kind         string       `json:"kind"` // static | param
	Key          string       `json:"key"`
	RawSample    string       `json:"rawSample,omitempty"`
	InferredType ParamType    `json:"inferredType,omitempty"`
	MatrixParams []DeltaParam `json:"matrixParams,omitempty"`
}

type DeltaEndpoint struct {
	Method        string         `json:"method"`
	CanonicalPath string         `json:"canonicalPath"`
	Segments      []DeltaSegment `json:"segments"`
	QueryParams   []DeltaParam   `json:"queryParams,omitempty"`
	Hits          uint64         `json:"hits"`
	DistinctIPEst int            `json:"distinctIpEst"`
}

type SiteDelta struct {
	Host        string          `json:"host"`
	WindowStart time.Time       `json:"windowStart"`
	WindowEnd   time.Time       `json:"windowEnd"`
	Endpoints   []DeltaEndpoint `json:"endpoints"`
}

type HardeningSpec struct {
	SiteHost      string        `json:"siteHost"`
	NodeID        int64         `json:"nodeId"`
	CanonicalPath string        `json:"canonicalPath"`
	Methods       []string      `json:"methods,omitempty"`
	Location      ParamLocation `json:"location"`
	ParamName     string        `json:"paramName"`
	SegmentIndex  int           `json:"segmentIndex,omitempty"`
	Type          ParamType     `json:"type"`
	MinLen        int           `json:"minLen,omitempty"`
	MaxLen        int           `json:"maxLen,omitempty"`
	EnumValues    []string      `json:"enumValues,omitempty"`
	CustomRegex   string        `json:"customRegex,omitempty"`
	Mode          string        `json:"mode"`   // observe | enforce
	Action        string        `json:"action"` // block | rate_limit | alert
}

var hostLabelRx = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

func CanonicalHost(host string) string {
	hasPort := strings.IndexByte(host, ':') >= 0
	if !hasPort && len(host) > 0 && host[0] != '[' && host[len(host)-1] != '.' && host[0] > ' ' && host[len(host)-1] > ' ' {
		clean := true
		for i := 0; i < len(host); i++ {
			c := host[i]
			if c >= 'A' && c <= 'Z' {
				clean = false
				break
			}
		}
		if clean {
			return host
		}
	}
	if hasPort {
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
}

func ValidHost(host string) bool {
	if host == "" || len(host) > 253 || CanonicalHost(host) != host {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) > 63 || !hostLabelRx.MatchString(label) {
			return false
		}
	}
	return true
}

func (p LearningPolicy) Validate() error {
	if p.Revision < 0 || len(p.Sites) > MaxLearningSites {
		return errors.New("站点地图学习配置版本无效或超出 128 个站点上限")
	}
	if p.DefaultSampleRate < 0 || p.DefaultSampleRate > 1 {
		return errors.New("默认采样率必须在 0 到 1 之间")
	}
	if p.DefaultMaxEndpoints < 0 || p.DefaultMaxEndpoints > 2048 {
		return errors.New("默认单站点学习端点数上限必须在 0–2048 之间")
	}
	for host, cfg := range p.Sites {
		if !ValidHost(host) {
			return errors.New("站点地图学习配置包含无效域名")
		}
		if cfg.SampleRate < 0 || cfg.SampleRate > 1 {
			return errors.New("采样率必须在 0 到 1 之间")
		}
		if cfg.MaxEndpoints < 0 || cfg.MaxEndpoints > 2048 {
			return errors.New("单站点学习端点数上限必须在 0–2048 之间")
		}
	}
	return nil
}

func (p *LearningPolicy) Active(host string, now time.Time) (LearningSiteConfig, bool) {
	if p == nil {
		return LearningSiteConfig{}, false
	}
	normHost := CanonicalHost(host)
	if !ValidHost(normHost) {
		return LearningSiteConfig{}, false
	}
	if cfg, ok := p.Sites[normHost]; ok {
		if !cfg.Enabled {
			return LearningSiteConfig{}, false
		}
		if cfg.ExpiresAt != nil && now.After(*cfg.ExpiresAt) {
			return LearningSiteConfig{}, false
		}
		if cfg.SampleRate <= 0 {
			cfg.SampleRate = DefaultSampleRate
		}
		if cfg.MaxEndpoints <= 0 {
			cfg.MaxEndpoints = DefaultMaxEndpoints
		}
		return cfg, true
	}
	if !p.DefaultEnabled {
		return LearningSiteConfig{}, false
	}
	sr := p.DefaultSampleRate
	if sr <= 0 || sr > 1 {
		sr = DefaultSampleRate
	}
	maxEP := p.DefaultMaxEndpoints
	if maxEP <= 0 || maxEP > 2048 {
		maxEP = DefaultMaxEndpoints
	}
	return LearningSiteConfig{
		Enabled:      true,
		SampleRate:   sr,
		MaxEndpoints: maxEP,
	}, true
}

func ValidLocation(loc ParamLocation) bool {
	switch loc {
	case LocPath, LocMatrix, LocMatrixPos, LocQuery, LocBody:
		return true
	default:
		return false
	}
}

func ValidType(t ParamType) bool {
	switch t {
	case TypeInt, TypeTimestampS, TypeTimestampMS, TypeISODatetime, TypeDate, TypeUUID, TypeHash, TypeBool, TypeDecimal, TypeEnum, TypeAlnumID, TypeString:
		return true
	default:
		return false
	}
}

func (d SiteDelta) Validate() error {
	if !ValidHost(d.Host) {
		return errors.New("invalid sitemap host")
	}
	if len(d.Endpoints) == 0 || len(d.Endpoints) > MaxDeltaEndpoints {
		return errors.New("invalid sitemap endpoint count")
	}
	for _, ep := range d.Endpoints {
		if len(ep.Method) == 0 || len(ep.Method) > 16 || len(ep.CanonicalPath) == 0 || len(ep.CanonicalPath) > MaxPathLen {
			return errors.New("invalid sitemap endpoint path or method")
		}
		if len(ep.Segments) > MaxDeltaSegments || len(ep.QueryParams) > MaxDeltaParams {
			return errors.New("sitemap endpoint exceeds segment or parameter bounds")
		}
		for _, seg := range ep.Segments {
			if len(seg.Key) == 0 || len(seg.Key) > 160 || len(seg.MatrixParams) > MaxDeltaParams {
				return errors.New("invalid sitemap segment")
			}
			if err := validateParams(seg.MatrixParams); err != nil {
				return err
			}
		}
		if err := validateParams(ep.QueryParams); err != nil {
			return err
		}
	}
	return nil
}

func validateParams(params []DeltaParam) error {
	for _, prm := range params {
		if !ValidLocation(prm.Location) || len(prm.Name) == 0 || len(prm.Name) > 128 || len(prm.Samples) > MaxParamSamples {
			return errors.New("invalid sitemap parameter")
		}
		for t := range prm.TypeCounts {
			if !ValidType(t) {
				return errors.New("invalid sitemap parameter type")
			}
		}
		for _, s := range prm.Samples {
			if len(s) > MaxSampleLen {
				return errors.New("sitemap parameter sample exceeds length limit")
			}
		}
	}
	return nil
}
