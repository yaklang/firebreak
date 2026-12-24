package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/secvec"
)

var (
	readOnlyPayloadModelOnce sync.Once
	readOnlyPayloadModel     *secvec.Model
	readOnlyPayloadModelErr  error
)

// ReadOnlyDefaultPayloadModel returns a process-wide shared read-only 128d SecVec payload model
// so read-only inference (PredictFast2x) and unsupervised clustering (ClusterAndTag2x) never deep-clone weights.
func ReadOnlyDefaultPayloadModel() (*secvec.Model, error) {
	readOnlyPayloadModelOnce.Do(func() {
		readOnlyPayloadModel, readOnlyPayloadModelErr = secvec.DefaultPayloadModel()
	})
	return readOnlyPayloadModel, readOnlyPayloadModelErr
}

const (
	SecVecModeObserve    = "observe"
	SecVecModeBalanced   = "balanced"
	SecVecModeStrict     = "strict"
	SecVecModeShadowDiff = "shadow_diff"

	SecVecPresetT4     = "T4"
	SecVecPresetT3     = "T3"
	SecVecPresetT2     = "T2"
	SecVecPresetCustom = "custom"
)

// SecVecPolicy configures secvec semantic funnel (.svmodel v3 DeepV3 + Oblivious GBDT + Allowlist Veto + Ragel Single-Pass + AVX2+FMA SIMD),
// T4/T3/T2 percentage triage thresholds, targeted honeypot induction, two-lane outbox telemetry,
// and hot-pushed .svmodel overrides.
type SecVecPolicy struct {
	// Optional, standalone only. Each entry is an exact, operator-verified
	// plain-text sink. Nothing is configured by default.
	LocalTextFields []SecVecTextField `json:"localTextFields,omitempty"`

	SiteTrial                  *SecVecSiteTrial `json:"siteTrial,omitempty"`
	Enabled                    bool             `json:"enabled"`
	Mode                       string           `json:"mode,omitempty"`                       // observe | balanced | strict | shadow_diff
	TriagePreset               string           `json:"triagePreset,omitempty"`               // T4 (>=90%) | T3 (>=80%) | T2 (>=55%) | custom
	MinCredibility             float32          `json:"minCredibility,omitempty"`             // [0.30..0.99], default 0.80 (80%)
	BypassThresholdOnConfirmed *bool            `json:"bypassThresholdOnConfirmed,omitempty"` // default true: Stage-3 confirmed content leaks bypass threshold
	BroadRegexObserveOnly      bool             `json:"broadRegexObserveOnly,omitempty"`      // optional P2-Broad observe mode for AI/code-heavy sites
	RetireLegacyRegexBuiltins  bool             `json:"retireLegacyRegexBuiltins,omitempty"`
	Sensitivity                string           `json:"sensitivity,omitempty"` // balanced | strict | low_fp
	FlagScoreThreshold         float32          `json:"flagScoreThreshold,omitempty"`
	WindowSeconds              int              `json:"windowSeconds,omitempty"`
	QuarantineSeconds          int              `json:"quarantineSeconds,omitempty"`
	ReportCooldownSeconds      int              `json:"reportCooldownSeconds,omitempty"`
	MaxDeepBytesKB             int              `json:"maxDeepBytesKB,omitempty"`
	MaxTotalBytesMB            int              `json:"maxTotalBytesMB,omitempty"`
	EnableTargetedInduction    bool             `json:"enableTargetedInduction,omitempty"`
	IdleEvidenceRateKBps       int              `json:"idleEvidenceRateKBps,omitempty"`
	CustomPayloadModel         []byte           `json:"customPayloadModel,omitempty"` // optional .svmodel v2/v3 binary
	ModelSHA256                string           `json:"modelSha256,omitempty"`
	ResetCustomModel           bool             `json:"resetCustomModel,omitempty"` // transient API flag for one-click rollback to builtin model
}

func boolPtr(v bool) *bool { return &v }

// ResetToBuiltinModel clears any hot-pushed custom .svmodel override so Edge & Core
// immediately revert to the embedded baseline secvec payload model.
func (s *SecVecPolicy) ResetToBuiltinModel() {
	if s == nil {
		return
	}
	s.CustomPayloadModel = nil
	s.ModelSHA256 = ""
	s.ResetCustomModel = false
}

// DefaultSecVecPolicy returns production-recommended defaults for secvec on Edge & Core.
// SecVec operates strictly as a non-blocking semantic detection & telemetry engine;
// all Edge traffic blocking/banning is governed exclusively by Core-distributed FireTpl rules
// and active bans (Edge Shield / Auto-Defense).
func DefaultSecVecPolicy() *SecVecPolicy {
	return &SecVecPolicy{
		Enabled:                    true,
		Mode:                       SecVecModeObserve,
		TriagePreset:               SecVecPresetT3,
		MinCredibility:             0.80,
		BypassThresholdOnConfirmed: boolPtr(true),
		RetireLegacyRegexBuiltins:  false,
		Sensitivity:                "balanced",
		FlagScoreThreshold:         8.0,
		WindowSeconds:              60,
		QuarantineSeconds:          300,
		ReportCooldownSeconds:      180,
		MaxDeepBytesKB:             256,
		MaxTotalBytesMB:            16,
		EnableTargetedInduction:    true,
		IdleEvidenceRateKBps:       32,
	}
}

func (s *SecVecPolicy) EffectiveMode() string {
	if s == nil || s.Mode == "" {
		return SecVecModeObserve
	}
	return s.Mode
}

// EffectiveMinCredibility returns the calibrated [0.30..0.99] minimum credibility score
// (mapping 30%..99% in Console UI) required before emitting observation telemetry to Core.
func (s *SecVecPolicy) EffectiveMinCredibility() float32 {
	if s == nil {
		return 0.80
	}
	if s.MinCredibility >= 0.30 && s.MinCredibility <= 0.99 {
		return s.MinCredibility
	}
	switch strings.ToUpper(strings.TrimSpace(s.TriagePreset)) {
	case SecVecPresetT4:
		return 0.90
	case SecVecPresetT2:
		return 0.55
	case SecVecPresetT3:
		return 0.80
	}
	switch s.Sensitivity {
	case "low_fp", "code_doc_safe":
		return 0.90
	case "strict":
		return 0.55
	default:
		return 0.80
	}
}

func (s *SecVecPolicy) EffectiveTriagePreset() string {
	mc := s.EffectiveMinCredibility()
	switch {
	case mc >= 0.895 && mc <= 0.905:
		return SecVecPresetT4
	case mc >= 0.795 && mc <= 0.805:
		return SecVecPresetT3
	case mc >= 0.545 && mc <= 0.555:
		return SecVecPresetT2
	default:
		return SecVecPresetCustom
	}
}

func (s *SecVecPolicy) ShouldBypassOnConfirmed() bool {
	return s == nil || s.BypassThresholdOnConfirmed == nil || *s.BypassThresholdOnConfirmed
}

// ShouldRetireLegacyRegexBuiltins always returns false: SecVec is a pure semantic
// detection & telemetry engine and must never retire or override Core-distributed
// FireTpl blocking rules on Edge.
func (s *SecVecPolicy) ShouldRetireLegacyRegexBuiltins() bool {
	return false
}

// SecVecSiteTrial is sent only to the selected node. Expiry is enforced
// on the request path even while Core is disconnected.
type SecVecSiteTrial struct {
	ID             string    `json:"id"`
	Edge           string    `json:"edge"`
	Host           string    `json:"host"`
	MinCredibility float32   `json:"minCredibility"`
	StartedAt      time.Time `json:"startedAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

func (t *SecVecSiteTrial) Active(now time.Time) bool {
	return t != nil && !now.Before(t.StartedAt) && now.Before(t.ExpiresAt)
}

func (s *SecVecPolicy) ReportingThreshold(edge, host string, now time.Time) float32 {
	if s != nil {
		if t := s.SiteTrial; t.Active(now) && t.Edge == edge && t.Host == CanonicalHost(host) {
			return t.MinCredibility
		}
	}
	return s.EffectiveMinCredibility()
}

func (s *SecVecPolicy) Validate() error {
	if s != nil && s.SiteTrial != nil {
		t := s.SiteTrial
		if t.ID == "" || t.Host == "" || CanonicalHost(t.Host) != t.Host || strings.Contains(t.Host, "*") || t.Edge == "" || t.MinCredibility < 0.3 || t.MinCredibility > 0.99 || !t.StartedAt.Before(t.ExpiresAt) || t.ExpiresAt.Sub(t.StartedAt) > 30*time.Minute {
			return errors.New("单站试调范围或时长无效")
		}
	}
	if s == nil {
		return nil
	}
	if err := validateLocalTextFields(s.LocalTextFields); err != nil {
		return err
	}
	if s.Mode != "" && !slices.Contains([]string{SecVecModeObserve, SecVecModeBalanced, SecVecModeStrict, SecVecModeShadowDiff}, s.Mode) {
		return errors.New("SecVec 运行模式仅支持 observe、balanced、strict 或 shadow_diff")
	}
	if p := strings.TrimSpace(s.TriagePreset); p != "" && !slices.Contains([]string{SecVecPresetT4, SecVecPresetT3, SecVecPresetT2, SecVecPresetCustom, "t4", "t3", "t2"}, p) {
		return errors.New("SecVec 分诊档位仅支持 T4、T3、T2 或 custom")
	}
	if s.MinCredibility != 0 && (s.MinCredibility < 0.30 || s.MinCredibility > 0.99) {
		return errors.New("SecVec 最低上报置信度需在 30%–99% (0.30–0.99) 之间")
	}
	if s.Sensitivity != "" && !slices.Contains([]string{"balanced", "strict", "low_fp", "code_doc_safe"}, s.Sensitivity) {
		return errors.New("SecVec 灵敏度仅支持 balanced、strict、low_fp 或 code_doc_safe")
	}
	if s.FlagScoreThreshold < 0 || s.FlagScoreThreshold > 1000 {
		return errors.New("SecVec 窗口风险阈值超出范围 (0–1000)")
	}
	if s.WindowSeconds < 0 || s.WindowSeconds > 3600 {
		return errors.New("SecVec 累计窗口需要在 1–3600 秒内")
	}
	if s.QuarantineSeconds < 0 || s.QuarantineSeconds > 86400 {
		return errors.New("SecVec 隔离时长需要在 1–86400 秒内")
	}
	if s.IdleEvidenceRateKBps < 0 || s.IdleEvidenceRateKBps > 4096 {
		return errors.New("SecVec 闲时证据带宽上限需要在 1–4096 KiB/s 内")
	}
	if len(s.CustomPayloadModel) > 2<<20 {
		return errors.New("自定义 .svmodel 模型体积不能超过 2 MiB")
	}
	if len(s.CustomPayloadModel) > 0 {
		sum := sha256.Sum256(s.CustomPayloadModel)
		hexSum := hex.EncodeToString(sum[:])
		if s.ModelSHA256 != "" && s.ModelSHA256 != hexSum {
			return errors.New("自定义 .svmodel SHA-256 校验和不匹配")
		}
		m, err := secvec.DecodeModel(s.CustomPayloadModel)
		if err != nil || m == nil || m.Space != secvec.SpacePayload || m.InputDim != secvec.DimPVec2x {
			return errors.New("需要有效的 128 维 Payload 模型")
		}
	}
	return nil
}

// SecVecContextFactor explains one concrete contextual signal (cross-request linkage,
// behavioral window, HTTP header/response, or white-box SecVec HTTP dimension) that drove
// a verdict even when the single HTTP request line looks ordinary.
type SecVecContextFactor struct {
	Category string  `json:"category"` // "linkage" | "behavior" | "http" | "response" | "vector"
	Label    string  `json:"label"`
	Detail   string  `json:"detail"`
	Signal   string  `json:"signal,omitempty"`
	Tone     string  `json:"tone,omitempty"` // "danger" | "warning" | "info"
	Weight   float32 `json:"weight,omitempty"`
}

// SecVecVerdictMeta carries compact vector telemetry, calibrated CWE/ATT&CK attribution,
// and 128-byte SQ8PVec2x embeddings from firebreak-edge to firebreak-core, plus optional
// Core-enriched white-box semantic interpretation fields for forensic evidence drawers.
type SecVecVerdictMeta struct {
	HTTP             *SecVecHTTP           `json:"httpObservation,omitempty"`
	Source           string                `json:"source,omitempty"` // "edge_secvec" | "core_secvec"
	CWE              string                `json:"cwe,omitempty"`
	CWENameCN        string                `json:"cweNameCn,omitempty"`
	AttackID         string                `json:"attackId,omitempty"`
	AttackNameCN     string                `json:"attackNameCn,omitempty"`
	AttackTactic     string                `json:"attackTactic,omitempty"`
	AttackTacticCN   string                `json:"attackTacticCn,omitempty"`
	KillChainPhaseCN string                `json:"killChainPhaseCn,omitempty"`
	ClassLabel       string                `json:"classLabel,omitempty"`
	ClassCN          string                `json:"classCn,omitempty"`
	Confidence       float32               `json:"confidence,omitempty"`
	Credibility      float32               `json:"credibility,omitempty"`
	TriageTier       string                `json:"triageTier,omitempty"`
	AttackerRole     string                `json:"attackerRole,omitempty"`
	ExploitSucceeded bool                  `json:"exploitSucceeded,omitempty"`
	WindowScore      float32               `json:"windowScore,omitempty"`
	WindowAttackHits uint32                `json:"windowAttackHits,omitempty"`
	DistinctCWEs     uint8                 `json:"distinctCwes,omitempty"`
	HighDensityBomb  bool                  `json:"highDensityBomb,omitempty"`
	MatchedLocation  string                `json:"matchedLocation,omitempty"`
	MatchedSnippet   string                `json:"matchedSnippet,omitempty"`
	SummaryCN        string                `json:"summaryCn,omitempty"`
	DescriptionCN    string                `json:"descriptionCn,omitempty"`
	ExplanationCN    string                `json:"explanationCn,omitempty"`
	MitigationCN     string                `json:"mitigationCn,omitempty"`
	TopDrivers       []string              `json:"topDrivers,omitempty"`
	ContextFactors   []SecVecContextFactor `json:"contextFactors,omitempty"`
	VecSQ8           []byte                `json:"vecSq8,omitempty"` // 128-byte SQ8PVec2x quantized vector
	IncidentID       string                `json:"incidentId,omitempty"`
	DigestOnly       bool                  `json:"digestOnly,omitempty"`
}

// NormalizeSecVecText strips invalid UTF-8 / replacement runes and normalizes
// legacy "概率" phrasing into domain-standard "置信度" terminology.
func NormalizeSecVecText(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ToValidUTF8(s, "")
	s = strings.ReplaceAll(s, "\uFFFD", "")
	s = strings.ReplaceAll(s, "概率为", "置信度判定为")
	s = strings.ReplaceAll(s, "攻击概率", "攻击置信度")
	s = strings.ReplaceAll(s, "概率", "置信度")
	return strings.TrimSpace(s)
}

// SecVecReportStats reports live Edge operational, protocol-decompression, allowlist-veto,
// and concept-drift / OOD counters for secvec & minirehs .rehs images.
type SecVecReportStats struct {
	EngineVersion                 string           `json:"engineVersion,omitempty"`
	HTTP                          *SecVecHTTPStats `json:"httpObservation,omitempty"`
	TrialSupported                bool             `json:"trialSupported,omitempty"`
	TrialID                       string           `json:"trialId,omitempty"`
	MinCredibility                float32          `json:"minCredibility,omitempty"`
	Enabled                       bool             `json:"enabled"`
	Mode                          string           `json:"mode,omitempty"`
	ModelSHA256                   string           `json:"modelSha256,omitempty"`
	RetiredRegexRules             int              `json:"retiredRegexRules,omitempty"`
	LoadedFromREHSImage           bool             `json:"loadedFromRehsImage,omitempty"`
	PrefilterAlwaysOn             int              `json:"prefilterAlwaysOn,omitempty"`
	TotalEvaluated                uint64           `json:"totalEvaluated,omitempty"`
	ShortCircuited                uint64           `json:"shortCircuited,omitempty"`
	BudgetThrottled               uint64           `json:"budgetThrottled,omitempty"`
	DensityBombs                  uint64           `json:"densityBombs,omitempty"`
	BenignRegexOrConfigSuppressed uint64           `json:"benignRegexOrConfigSuppressed,omitempty"`
	LowCredSuppressed             uint64           `json:"lowCredSuppressed,omitempty"`
	FastSkippedParams             uint64           `json:"fastSkippedParams,omitempty"`
	AllowlistVetoed               uint64           `json:"allowlistVetoed,omitempty"`
	OODAbstained                  uint64           `json:"oodAbstained,omitempty"`
	T2GrayZoneObserved            uint64           `json:"t2GrayZoneObserved,omitempty"`
	DecompressedBodies            uint64           `json:"decompressedBodies,omitempty"`
	CompressionBombsTruncated     uint64           `json:"compressionBombsTruncated,omitempty"`
	TargetedInductionTriggered    uint64           `json:"targetedInductionTriggered,omitempty"`
	ShadowAgreements              uint64           `json:"shadowAgreements,omitempty"`
	ShadowRegexFPFiltered         uint64           `json:"shadowRegexFpFiltered,omitempty"`
	ShadowSecVecNovelHits         uint64           `json:"shadowSecVecNovelHits,omitempty"`
	DigestsEmitted                uint64           `json:"digestsEmitted,omitempty"`
	IdleEvidenceFlushed           uint64           `json:"idleEvidenceFlushed,omitempty"`
}

// secvecRetiredRegexBuiltins lists the 17 Group-A pure-regex L7 & dual-channel vulnerability
// builtin rules retired when SecVecPolicy.RetireLegacyRegexBuiltins is enabled.
var secvecRetiredRegexBuiltins = map[string]bool{
	"fb-sqli-union-select":       true, // 01 -> ClassSQLi
	"fb-sqli-error-confirmed":    true, // 02 -> ClassSQLi + RespStackTraceLeak / TfcExploitSucceeded
	"fb-sqli-time-blind":         true, // 03 -> ClassSQLi + FlowMeta.LatencyMs / TfcExploitSucceeded
	"fb-cmdi-shell-exec":         true, // 04 -> ClassCMDi
	"fb-rce-java-ognl-spel":      true, // 05 -> ClassJNDI + ClassSSTI
	"fb-rce-ssti-confirmed":      true, // 06 -> ClassSSTI + TfcExploitSucceeded
	"fb-rce-php-webshell":        true, // 07 -> ClassCodeWebShell
	"fb-xxe-external-entity":     true, // 08 -> ClassXXE
	"fb-lfi-path-traversal":      true, // 09 -> ClassPathTraversal
	"fb-lfi-file-leak-confirmed": true, // 10 -> ClassPathTraversal + RespCmdEcho/RespSecretConfigLeak
	"fb-ssrf-cloud-metadata":     true, // 11 -> ClassSSRF
	"fb-ssrf-metadata-confirmed": true, // 12 -> ClassSSRF + RespSecretConfigLeak
	"fb-xss-script-event":        true, // 15 -> ClassXSS
	"fb-xss-reflected-confirmed": true, // 16 -> ClassXSS + TfcExploitSucceeded
	"fb-proto-crlf-injection":    true, // 18 -> ClassCRLF
	"fb-deser-magic-bytes":       true, // 19 -> ClassDeserialization
	"fb-auth-jwt-none-alg":       true, // 22 -> ClassAuthTamper
}

// IsSecVecRetiredRegexBuiltin reports whether ruleID is one of the 17 legacy pure-regex
// vulnerability rules superseded by secvec semantic & bidirectional flow analysis.
func IsSecVecRetiredRegexBuiltin(ruleID string) bool {
	return secvecRetiredRegexBuiltins[ruleID]
}

var broadSingleChannelRegexBuiltins = map[string]bool{
	"fb-sqli-union-select":  true,
	"fb-cmdi-shell-exec":    true,
	"fb-rce-java-ognl-spel": true,
	"fb-rce-php-webshell":   true,
	"fb-lfi-path-traversal": true,
	"fb-xss-script-event":   true,
}

// IsBroadSingleChannelRegexBuiltin reports whether ruleID is one of the 6 single-channel
// broad syntax builtin rules prone to overlapping with authentic WAF rules, DevOps configs,
// or AI/technical prose when no smuggled exploit primitive is present.
func IsBroadSingleChannelRegexBuiltin(ruleID string) bool {
	return broadSingleChannelRegexBuiltins[ruleID]
}

// BaselineSecVecOptimized returns the streamlined deterministic & behavioral builtin rule set
// (multipart upload extension, HTTP smuggling framing, DLP response sanitize/PII, and frequency
// rules) paired with secvec after retiring the 17 legacy pure-regex exploit signatures.
func BaselineSecVecOptimized() []Version {
	all := Baseline()
	out := make([]Version, 0, len(all))
	for _, v := range all {
		if IsSecVecRetiredRegexBuiltin(v.ID) {
			continue
		}
		out = append(out, v)
	}
	return out
}
