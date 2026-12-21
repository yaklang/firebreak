package firetpl

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp/syntax"
	"runtime"
	"slices"
	"strconv"

	"github.com/yaklang/minirehs"
)

// PrefilterPatternMeta is the exported serializable metadata mapping each minirehs PatternID
// back to its owning rule index, forensic pattern label, and HTTP part.
type PrefilterPatternMeta struct {
	RuleIndex int    `json:"ruleIndex"`
	Label     string `json:"label"`
	Part      string `json:"part,omitempty"`
}

// PrefilterBinaryMeta serializes raw non-ASCII binary fast-pattern needles alongside .rehs images
// so byte sequences containing bytes >= 0x80 are preserved without UTF-8 rune distortion.
type PrefilterBinaryMeta struct {
	RuleIndex int    `json:"ruleIndex"`
	Label     string `json:"label"`
	Needle    []byte `json:"needle"`
	Part      string `json:"part,omitempty"`
}

// PrebuiltChannelImage holds a Core-precompiled zstd-compressed .rehs binary image
// (produced by minirehs.Database.MarshalImage) and rule mapping tables for zero-compile Edge loading.
type PrebuiltChannelImage struct {
	Channel     string                 `json:"channel"`
	NumRules    int                    `json:"numRules"`
	Image       []byte                 `json:"image,omitempty"`
	Metas       []PrefilterPatternMeta `json:"metas,omitempty"`
	Binaries    []PrefilterBinaryMeta  `json:"binaries,omitempty"`
	AlwaysEval  []int                  `json:"alwaysEval,omitempty"`
	NumPatterns int                    `json:"numPatterns"`
	NumAlwaysOn int                    `json:"numAlwaysOn"`
}

// PrebuiltPolicyImages bundles Core-compiled .rehs binary images for an immutable policy generation.
// When verified against RulesHash on firebreak-edge, Edge restores both Request and Response
// BackendMVS databases via minirehs.LoadImage with zero regex AST parsing or NFA/DFA construction.
type PrebuiltPolicyImages struct {
	RulesHash          string                `json:"rulesHash"`
	Req                *PrebuiltChannelImage `json:"req,omitempty"`
	Resp               *PrebuiltChannelImage `json:"resp,omitempty"`
	HasActiveResponse  bool                  `json:"hasActiveResponse"`
	NeedsNormReqScan   bool                  `json:"needsNormReqScan"`
	AnyRespStatus      bool                  `json:"anyRespStatus"`
	ActiveRespStatuses []int                 `json:"activeRespStatuses,omitempty"`
}

// ComputePrefilterRulesHash computes a deterministic SHA-256 fingerprint over ordered rule sources and channel config.
func ComputePrefilterRulesHash(channels ChannelConfig, entries []PrefilterRuleEntry) string {
	h := sha256.New()
	h.Write([]byte("firebreak-rehs-v1|"))
	if channels.DisableRequest {
		h.Write([]byte("noreq|"))
	}
	if channels.DisableResponse {
		h.Write([]byte("noresp|"))
	}
	h.Write([]byte{'\n'})
	for _, e := range entries {
		h.Write([]byte(strconv.Itoa(e.RuleIndex)))
		h.Write([]byte{'|'})
		h.Write([]byte(e.Engine))
		h.Write([]byte{'|'})
		h.Write([]byte(strconv.Itoa(int(e.ChannelMode))))
		h.Write([]byte{'|'})
		if e.Compiled != nil && e.Compiled.Template != nil {
			h.Write([]byte(e.Compiled.Template.ID))
		}
		h.Write([]byte{'|'})
		h.Write([]byte(e.RawSource))
		h.Write([]byte{'|'})
		h.Write([]byte(e.SuricataSrc))
		h.Write([]byte{'\n'})
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum)
}

// NormalizeRegexForMVS lowers regex complexity at compile time by stripping unneeded
// capturing groups (...) -> (?:...) when keepCaptures is false while preserving full semantics.
func NormalizeRegexForMVS(expr string, keepCaptures bool) string {
	if expr == "" || keepCaptures {
		return expr
	}
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		// PCRE-specific constructs (lookaround/backref) are preserved verbatim for BackendMVS PCRE2 confirmation.
		return expr
	}
	stripCapturesInPlace(re)
	return re.String()
}

func stripCapturesInPlace(re *syntax.Regexp) {
	if re == nil {
		return
	}
	for _, sub := range re.Sub {
		stripCapturesInPlace(sub)
	}
	if re.Op == syntax.OpCapture && len(re.Sub) == 1 {
		child := re.Sub[0]
		*re = *child
	}
}

// UnanchorRegexForPrefilter strips field-boundary anchors (^, $, \A, \z) and unneeded captures
// so a sub-part regex (e.g. req.path ^/admin) remains Zero-FN when prefiltering a full raw HTTP packet.
func UnanchorRegexForPrefilter(expr string) string {
	if expr == "" {
		return expr
	}
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return expr
	}
	stripCapturesAndAnchorsInPlace(re)
	return re.String()
}

func stripCapturesAndAnchorsInPlace(re *syntax.Regexp) {
	if re == nil {
		return
	}
	for _, sub := range re.Sub {
		stripCapturesAndAnchorsInPlace(sub)
	}
	switch re.Op {
	case syntax.OpCapture:
		if len(re.Sub) == 1 {
			child := re.Sub[0]
			*re = *child
		}
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		*re = syntax.Regexp{Op: syntax.OpEmptyMatch}
	}
}

// IsPureASCIINeedle reports whether every byte in needle is < 0x80 so Go regexp/syntax
// \xNN escapes map 1:1 to single UTF-8 bytes inside minirehs without multibyte rune expansion.
func IsPureASCIINeedle(needle []byte) bool {
	for _, c := range needle {
		if c >= 0x80 {
			return false
		}
	}
	return len(needle) > 0
}

// HexBytesToMinirehsRegex converts a pure-ASCII binary byte needle (< 0x80) into an exact hex-escaped
// minirehs regex literal so BackendMVS scans ASCII binary signatures in a single SIMD pass.
func HexBytesToMinirehsRegex(needle []byte) string {
	var b bytes.Buffer
	b.Grow(len(needle) * 4)
	for _, c := range needle {
		fmt.Fprintf(&b, `\x%02x`, c)
	}
	return b.String()
}

// MarshalChannelImage exports a compiled ChannelPrefilter into a serializable .rehs image bundle.
func (c *ChannelPrefilter) MarshalChannelImage() (*PrebuiltChannelImage, error) {
	if c == nil {
		return nil, nil
	}
	out := &PrebuiltChannelImage{
		Channel:    c.channel,
		NumRules:   c.numRules,
		Metas:      append([]PrefilterPatternMeta(nil), c.metas...),
		AlwaysEval: append([]int(nil), c.alwaysEval...),
	}
	if len(c.binaries) > 0 {
		out.Binaries = make([]PrefilterBinaryMeta, len(c.binaries))
		for i, bp := range c.binaries {
			out.Binaries[i] = PrefilterBinaryMeta{
				RuleIndex: bp.ruleIndex,
				Label:     bp.label,
				Needle:    append([]byte(nil), bp.needle...),
				Part:      bp.part,
			}
		}
	}
	if c.db != nil {
		info := c.db.Info()
		out.NumPatterns = info.NumPatterns
		out.NumAlwaysOn = info.NumAlwaysOn
		img, err := c.db.MarshalImage()
		if err != nil {
			return nil, err
		}
		out.Image = img
	}
	return out, nil
}

// MarshalImages serializes both Request and Response BackendMVS databases into zstd .rehs binary images.
func (pf *PolicyPrefilter) MarshalImages(rulesHash string) (*PrebuiltPolicyImages, error) {
	if pf == nil {
		return nil, nil
	}
	reqImg, err := pf.Req.MarshalChannelImage()
	if err != nil {
		return nil, fmt.Errorf("marshal request .rehs image: %w", err)
	}
	respImg, err := pf.Resp.MarshalChannelImage()
	if err != nil {
		return nil, fmt.Errorf("marshal response .rehs image: %w", err)
	}
	var statuses []int
	for st := range pf.activeRespStatus {
		statuses = append(statuses, st)
	}
	slices.Sort(statuses)
	return &PrebuiltPolicyImages{
		RulesHash:          rulesHash,
		Req:                reqImg,
		Resp:               respImg,
		HasActiveResponse:  pf.HasActiveResponse,
		NeedsNormReqScan:   pf.NeedsNormReqScan,
		AnyRespStatus:      pf.anyRespStatus,
		ActiveRespStatuses: statuses,
	}, nil
}

// PrecompilePolicyImages compiles a PolicyPrefilter on Core and exports its .rehs binary images.
func PrecompilePolicyImages(entries []PrefilterRuleEntry, rulesHash string) (*PolicyPrefilter, *PrebuiltPolicyImages, error) {
	pf := NewPolicyPrefilter(entries)
	imgs, err := pf.MarshalImages(rulesHash)
	if err != nil {
		return pf, nil, err
	}
	return pf, imgs, nil
}

func loadChannelFromImage(img *PrebuiltChannelImage) (*ChannelPrefilter, error) {
	if img == nil {
		return &ChannelPrefilter{}, nil
	}
	cp := &ChannelPrefilter{
		channel:    img.Channel,
		numRules:   img.NumRules,
		metas:      append([]PrefilterPatternMeta(nil), img.Metas...),
		alwaysEval: append([]int(nil), img.AlwaysEval...),
	}
	if len(img.Binaries) > 0 {
		cp.binaries = make([]binaryPattern, len(img.Binaries))
		for i, bm := range img.Binaries {
			cp.binaries[i] = binaryPattern{
				ruleIndex: bm.RuleIndex,
				label:     bm.Label,
				needle:    append([]byte(nil), bm.Needle...),
				part:      bm.Part,
			}
		}
	}
	if len(img.Image) > 0 {
		db, err := minirehs.LoadImage(img.Image)
		if err != nil {
			return nil, err
		}
		cp.db = db
		cp.pool = NewScratchPool(db)
	}
	return cp, nil
}

// LoadPolicyPrefilterFromImages restores a PolicyPrefilter directly from Core-compiled .rehs images
// via minirehs.LoadImage without parsing or compiling any regular expressions on Edge.
func LoadPolicyPrefilterFromImages(imgs *PrebuiltPolicyImages) (*PolicyPrefilter, error) {
	if imgs == nil {
		return nil, fmt.Errorf("prebuilt policy images is nil")
	}
	reqCP, err := loadChannelFromImage(imgs.Req)
	if err != nil {
		return nil, fmt.Errorf("load request .rehs image: %w", err)
	}
	respCP, err := loadChannelFromImage(imgs.Resp)
	if err != nil {
		reqCP.Close()
		return nil, fmt.Errorf("load response .rehs image: %w", err)
	}
	statusMap := make(map[int]bool, len(imgs.ActiveRespStatuses))
	for _, st := range imgs.ActiveRespStatuses {
		statusMap[st] = true
	}
	pf := &PolicyPrefilter{
		Req:               reqCP,
		Resp:              respCP,
		HasActiveResponse: imgs.HasActiveResponse,
		NeedsNormReqScan:  imgs.NeedsNormReqScan,
		anyRespStatus:     imgs.AnyRespStatus,
		activeRespStatus:  statusMap,
		LoadedFromImage:   true,
	}
	runtime.SetFinalizer(pf, (*PolicyPrefilter).Close)
	return pf, nil
}

// NewPolicyPrefilterOrLoad restores PolicyPrefilter from verified Core .rehs images if present,
// otherwise uses local disk-cached minirehs.LoadOrCompile (when cacheDir != "") or compiles in memory.
func NewPolicyPrefilterOrLoad(entries []PrefilterRuleEntry, imgs *PrebuiltPolicyImages, expectedHash string, cacheDir string) *PolicyPrefilter {
	if imgs != nil && expectedHash != "" && imgs.RulesHash == expectedHash {
		if pf, err := LoadPolicyPrefilterFromImages(imgs); err == nil {
			return pf
		}
	}
	return newPolicyPrefilterInternal(entries, cacheDir, expectedHash)
}

func compileOrCacheChannelDB(cacheDir, rulesHash, channel string, patterns []minirehs.Pattern, opts ...minirehs.Option) (minirehs.Database, error) {
	if cacheDir != "" && rulesHash != "" {
		rehsDir := filepath.Join(cacheDir, "rehs_cache")
		if mkErr := os.MkdirAll(rehsDir, 0755); mkErr == nil {
			shortHash := rulesHash
			if len(shortHash) > 24 {
				shortHash = shortHash[:24]
			}
			cachePath := filepath.Join(rehsDir, fmt.Sprintf("%s-%s.rehs", channel, shortHash))
			if db, err := minirehs.LoadOrCompile(cachePath, patterns, opts...); err == nil {
				return db, nil
			}
		}
	}
	return minirehs.Compile(patterns, opts...)
}

// SinglePassSpanSanitizer compiles one or more regex/literal patterns into a single
// minirehs BackendMVS database with WithReportLocation(true), performing multi-pattern
// redaction in one byte-stream pass instead of N separate PCRE2 FindAll passes.
type SinglePassSpanSanitizer struct {
	db   minirehs.Database
	pool *ScratchPool
}

// CompileSpanSanitizer builds a single-pass BackendMVS span locator for response DLP sanitization.
func CompileSpanSanitizer(patterns []minirehs.Pattern) (*SinglePassSpanSanitizer, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	db, err := minirehs.Compile(
		patterns,
		minirehs.WithBackend(minirehs.BackendMVS),
		minirehs.WithReportLocation(true),
		minirehs.WithMinLiteralLen(2),
	)
	if err != nil {
		return nil, err
	}
	s := &SinglePassSpanSanitizer{
		db:   db,
		pool: NewScratchPool(db),
	}
	runtime.SetFinalizer(s, (*SinglePassSpanSanitizer).Close)
	return s, nil
}

func (s *SinglePassSpanSanitizer) Close() {
	if s == nil || s.db == nil {
		return
	}
	runtime.SetFinalizer(s, nil)
	if s.pool != nil {
		s.pool.Close()
		s.pool = nil
	}
	_ = s.db.Close()
	s.db = nil
}

type byteSpan struct {
	from, to int
}

// ReplaceAll scans subject once via BackendMVS and replaces up to maxRepl non-overlapping matched spans with mask.
func (s *SinglePassSpanSanitizer) ReplaceAll(subject, mask []byte, maxRepl int) ([]byte, int, bool) {
	if s == nil || s.db == nil || len(subject) == 0 {
		return subject, 0, false
	}
	sc, err := s.pool.Get()
	if err != nil || sc == nil {
		return subject, 0, false
	}
	defer s.pool.Put(sc)

	var spans []byteSpan
	invalidLoc := false
	err = s.db.Scan(subject, sc, func(m minirehs.Match) bool {
		if m.From < 0 || m.To <= m.From || m.To > len(subject) {
			invalidLoc = true
			return false
		}
		spans = append(spans, byteSpan{from: m.From, to: m.To})
		return true
	})
	if err != nil || invalidLoc {
		return subject, 0, false
	}
	if len(spans) == 0 {
		return subject, 0, true
	}
	slices.SortFunc(spans, func(a, b byteSpan) int {
		if a.from != b.from {
			return a.from - b.from
		}
		return b.to - a.to // leftmost-longest when starting at same offset
	})

	if maxRepl <= 0 {
		maxRepl = MaxSanitizeReplacements
	}
	var out bytes.Buffer
	out.Grow(len(subject))
	cursor := 0
	replaced := 0
	for _, sp := range spans {
		if replaced >= maxRepl {
			break
		}
		if sp.from < cursor {
			continue
		}
		out.Write(subject[cursor:sp.from])
		out.Write(mask)
		cursor = sp.to
		replaced++
	}
	out.Write(subject[cursor:])
	return out.Bytes(), replaced, true
}
