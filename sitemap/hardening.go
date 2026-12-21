package sitemap

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/yaklang/firebreak/firetpl"
	"gopkg.in/yaml.v3"
)

func valuePatternForSpec(spec HardeningSpec) (string, error) {
	if custom := strings.TrimSpace(spec.CustomRegex); custom != "" {
		if len(custom) > 512 {
			return "", errors.New("自定义正则不能超过 512 字节")
		}
		if _, err := firetpl.CompilePCRE(custom, false); err != nil {
			return "", fmt.Errorf("自定义正则校验失败：%w", err)
		}
		return "(?:" + custom + ")", nil
	}
	maxLen := spec.MaxLen
	if maxLen <= 0 || maxLen > 1024 {
		maxLen = defaultMaxLen(spec.Type)
	}
	minLen := spec.MinLen
	if minLen < 0 {
		minLen = 0
	}
	switch spec.Type {
	case TypeInt:
		digits := min(max(maxLen, 1), 18)
		return fmt.Sprintf(`-?\d{1,%d}`, digits), nil
	case TypeTimestampS:
		return `\d{10}`, nil
	case TypeTimestampMS:
		return `\d{13}`, nil
	case TypeDate:
		return `(?:\d{4}-\d{2}-\d{2}|\d{8})`, nil
	case TypeISODatetime:
		return `\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`, nil
	case TypeUUID:
		return `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`, nil
	case TypeHash:
		return `(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})`, nil
	case TypeBool:
		return `(?:true|false|0|1)`, nil
	case TypeDecimal:
		return `-?\d{1,12}(?:\.\d{1,8})?`, nil
	case TypeAlnumID:
		lo := max(1, min(minLen, maxLen))
		return fmt.Sprintf(`[A-Za-z0-9_-]{%d,%d}`, lo, maxLen), nil
	case TypeEnum:
		if len(spec.EnumValues) == 0 || len(spec.EnumValues) > 32 {
			return "", errors.New("枚举硬化需要 1–32 个允许值")
		}
		quoted := make([]string, 0, len(spec.EnumValues))
		for _, v := range spec.EnumValues {
			v = strings.TrimSpace(v)
			if v == "" || len(v) > 128 {
				return "", errors.New("枚举值不能为空且不能超过 128 字节")
			}
			quoted = append(quoted, regexp.QuoteMeta(v))
		}
		return "(?:" + strings.Join(quoted, "|") + ")", nil
	case TypeString:
		lo := max(0, min(minLen, maxLen))
		return fmt.Sprintf(`[^<>"'\x60;\\()\r\n]{%d,%d}`, lo, maxLen), nil
	default:
		return "", fmt.Errorf("不支持的硬化参数类型：%s", spec.Type)
	}
}

func defaultMaxLen(t ParamType) int {
	switch t {
	case TypeInt:
		return 18
	case TypeTimestampS:
		return 10
	case TypeTimestampMS:
		return 13
	case TypeUUID:
		return 36
	case TypeBool:
		return 5
	case TypeAlnumID:
		return 64
	default:
		return 128
	}
}

// CompileHardeningTemplate generates a positive-security firebreak-tpl/v1 YAML rule
// for the specified endpoint parameter and validates it through the live FireTpl compiler.
func CompileHardeningTemplate(spec HardeningSpec) (yamlSource string, ruleID string, err error) {
	host := CanonicalHost(spec.SiteHost)
	if !ValidHost(host) {
		return "", "", errors.New("需要规范的目标站点域名")
	}
	canonPath := strings.TrimSpace(spec.CanonicalPath)
	if canonPath == "" || !strings.HasPrefix(canonPath, "/") || len(canonPath) > MaxPathLen {
		return "", "", errors.New("需要规范的端点路径")
	}
	if !ValidLocation(spec.Location) || spec.Location == LocBody {
		return "", "", errors.New("当前硬化编译支持 path、matrix、matrix_pos、query 参数位置")
	}
	if strings.TrimSpace(spec.ParamName) == "" {
		return "", "", errors.New("参数名称不能为空")
	}
	mode := spec.Mode
	if mode == "" {
		mode = "observe"
	}
	if mode != "observe" && mode != "enforce" {
		return "", "", errors.New("规则运行模式仅支持 observe 或 enforce")
	}
	action := spec.Action
	if action == "" {
		action = "block"
	}
	if action != "block" && action != "rate_limit" && action != "alert" {
		return "", "", errors.New("规则处置动作仅支持 block、rate_limit 或 alert")
	}

	valPat, err := valuePatternForSpec(spec)
	if err != nil {
		return "", "", err
	}

	pathShapeRx, pathGlobs, staticHint := buildPathMatchers(canonPath)
	hostRx := `^` + regexp.QuoteMeta(host) + `(?::\d+)?$`

	matchers := []firetpl.MatcherSpec{
		{
			Name:            "target_host",
			Type:            "regex",
			Part:            "host",
			Regex:           []string{hostRx},
			CaseInsensitive: true,
		},
		{
			Name:  "endpoint_shape",
			Type:  "regex",
			Part:  "path",
			Regex: []string{pathShapeRx},
		},
	}

	var fastHint string
	_, re2Err := regexp.Compile(valPat)
	useRE2PositiveInversion := re2Err == nil && isPrintableASCIIParam(spec.ParamName)

	switch spec.Location {
	case LocQuery:
		if useRE2PositiveInversion {
			keyEq := spec.ParamName + "="
			nonTarget := nonTargetDelimitedTokenRE2(keyEq, '&', "")
			validAllRx := `^(?:(?:` + nonTarget + `|` + regexp.QuoteMeta(keyEq) + `(?:` + valPat + `))(?:&|$))*$`
			matchers = append(matchers, firetpl.MatcherSpec{
				Name:     "positive_query_type_guard",
				Type:     "regex",
				Part:     "query",
				Regex:    []string{validAllRx},
				Negative: true,
			})
		} else {
			qRx := `(?:^|&)` + regexp.QuoteMeta(spec.ParamName) + `=(?!` + valPat + `(?:&|$))`
			matchers = append(matchers, firetpl.MatcherSpec{
				Name:  "positive_query_type_guard",
				Type:  "regex",
				Part:  "query",
				Regex: []string{qRx},
			})
		}
		fastHint = spec.ParamName + "="
	case LocMatrix:
		prefixRx := segmentPrefixRegex(canonPath, spec.SegmentIndex)
		if useRE2PositiveInversion {
			keyEq := spec.ParamName + "="
			nonTarget := nonTargetDelimitedTokenRE2(keyEq, ';', `/`)
			validMatrixRx := `^` + prefixRx + `[^/;]*(?:;(?:` + nonTarget + `|` + regexp.QuoteMeta(keyEq) + `(?:` + valPat + `)))*(?:/.*)?$`
			matchers = append(matchers, firetpl.MatcherSpec{
				Name:     "positive_matrix_type_guard",
				Type:     "regex",
				Part:     "path",
				Regex:    []string{validMatrixRx},
				Negative: true,
			})
		} else {
			mRx := `^` + prefixRx + `[^/;]*;` + regexp.QuoteMeta(spec.ParamName) + `=(?!` + valPat + `(?:;|/|$))`
			matchers = append(matchers, firetpl.MatcherSpec{
				Name:  "positive_matrix_type_guard",
				Type:  "regex",
				Part:  "path",
				Regex: []string{mRx},
			})
		}
		fastHint = ";" + spec.ParamName + "="
	case LocMatrixPos:
		posIdx := parseMatrixPosIndex(spec.ParamName)
		prefixRx := segmentPrefixRegex(canonPath, spec.SegmentIndex)
		skipSemi := ""
		if posIdx > 1 {
			skipSemi = fmt.Sprintf(`(?:;[^/;]*){%d}`, posIdx-1)
		}
		if useRE2PositiveInversion {
			presentRx := `^` + prefixRx + `[^/;]*` + skipSemi + `;[^/;]+`
			validPosRx := `^` + prefixRx + `[^/;]*` + skipSemi + `;(?:` + valPat + `)(?:;|/|$)`
			matchers = append(matchers,
				firetpl.MatcherSpec{
					Name:  "matrix_pos_present",
					Type:  "regex",
					Part:  "path",
					Regex: []string{presentRx},
				},
				firetpl.MatcherSpec{
					Name:     "positive_matrix_pos_guard",
					Type:     "regex",
					Part:     "path",
					Regex:    []string{validPosRx},
					Negative: true,
				},
			)
		} else {
			mRx := `^` + prefixRx + `[^/;]*` + skipSemi + `;(?!` + valPat + `(?:;|/|$))`
			matchers = append(matchers, firetpl.MatcherSpec{
				Name:  "positive_matrix_pos_guard",
				Type:  "regex",
				Part:  "path",
				Regex: []string{mRx},
			})
		}
		// Never emit 1-byte ";" fast_pattern (which matches every Cookie/Content-Type header); use static path segment or host.
		if len(staticHint) >= 2 {
			fastHint = staticHint
		}
	case LocPath:
		prefixRx := segmentPrefixRegex(canonPath, spec.SegmentIndex)
		if useRE2PositiveInversion {
			validPathRx := `^` + prefixRx + `(?:` + valPat + `)(?:;|/|$)`
			matchers = append(matchers, firetpl.MatcherSpec{
				Name:     "positive_path_type_guard",
				Type:     "regex",
				Part:     "path",
				Regex:    []string{validPathRx},
				Negative: true,
			})
		} else {
			pRx := `^` + prefixRx + `(?!` + valPat + `(?:;|/|$))[^/;]+`
			matchers = append(matchers, firetpl.MatcherSpec{
				Name:  "positive_path_type_guard",
				Type:  "regex",
				Part:  "path",
				Regex: []string{pRx},
			})
		}
		if len(staticHint) >= 2 {
			fastHint = staticHint
		}
	}

	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%d", host, canonPath, spec.Location, spec.ParamName, spec.SegmentIndex)))
	ruleID = "sitemap-" + hex.EncodeToString(sum[:6])

	name := fmt.Sprintf("站点地图参数硬化 · %s (%s:%s)", spec.ParamName, spec.Location, spec.Type)
	if len([]rune(name)) > 76 {
		name = clipRunes(name, 76)
	}

	var methods []string
	for _, m := range spec.Methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m != "" {
			methods = append(methods, m)
		}
	}

	var fastSpec *firetpl.FastPatternSpec
	if spec.Location == LocQuery && len(fastHint) >= 2 {
		fastSpec = &firetpl.FastPatternSpec{Part: "query", Literals: []string{fastHint}}
	} else if len(fastHint) >= 2 {
		fastSpec = &firetpl.FastPatternSpec{Part: "path", Literals: []string{fastHint}}
	} else {
		fastSpec = &firetpl.FastPatternSpec{Part: "host", Literals: []string{host}}
	}

	tpl := firetpl.Template{
		Schema: firetpl.SchemaV1,
		ID:     ruleID,
		Meta: firetpl.Meta{
			Name:        name,
			Description: fmt.Sprintf("站点 %s 路径 %s 的 %s 参数「%s」正向强类型约束（要求：%s，拒绝畸形与注入变形）", host, canonPath, spec.Location, spec.ParamName, spec.Type),
			Severity:    "high",
			Category:    "positive-hardening",
			OWASP:       "API3:2023",
			Priority:    50,
			Tags:        []string{"sitemap", "self-learning", string(spec.Type)},
		},
		Request: &firetpl.RequestSpec{
			FastPattern:       fastSpec,
			Methods:           methods,
			Paths:             &firetpl.PathFilter{Include: pathGlobs},
			Transforms:        []string{"url_decode"},
			MatchersCondition: "and",
			Matchers:          matchers,
		},
		Mitigation: firetpl.MitigationSpec{
			Mode:   mode,
			Action: action,
		},
	}

	rawBytes, err := yaml.Marshal(tpl)
	if err != nil {
		return "", "", err
	}
	yamlSource = string(rawBytes)
	if _, err := firetpl.CompileYAML(yamlSource, firetpl.ChannelConfig{}); err != nil {
		return "", "", fmt.Errorf("生成硬化模板校验失败：%w", err)
	}
	return yamlSource, ruleID, nil
}

// TestHardeningValue tests a concrete sample value against the compiled FireTpl template.
func TestHardeningValue(spec HardeningSpec, rawValue string) (allowed bool, reason string, yamlSource string, err error) {
	yamlSource, _, err = CompileHardeningTemplate(spec)
	if err != nil {
		return false, "", "", err
	}
	ct, err := firetpl.CompileYAML(yamlSource, firetpl.ChannelConfig{})
	if err != nil {
		return false, "", "", err
	}

	host := CanonicalHost(spec.SiteHost)
	method := "GET"
	if len(spec.Methods) > 0 && strings.TrimSpace(spec.Methods[0]) != "" {
		method = strings.ToUpper(strings.TrimSpace(spec.Methods[0]))
	}
	path, query := synthesizeSampleTarget(spec, rawValue)
	res, err := ct.EvalRequest(&firetpl.RequestInput{
		IP:     "198.51.100.10",
		Host:   host,
		Method: method,
		Path:   path,
		RawURI: path + suffixQuery(query),
		Query:  query,
	})
	if err != nil {
		return false, "", yamlSource, err
	}
	if res.Matched {
		return false, fmt.Sprintf("命中正向硬化规则：参数「%s」不符合强类型 %s（已拦截潜在注入/畸形变形）", spec.ParamName, spec.Type), yamlSource, nil
	}
	return true, fmt.Sprintf("校验放行：参数「%s」符合强类型 %s 约束", spec.ParamName, spec.Type), yamlSource, nil
}

func synthesizeSampleTarget(spec HardeningSpec, rawValue string) (string, string) {
	rawSegs := strings.Split(strings.Trim(spec.CanonicalPath, "/"), "/")
	outSegs := make([]string, 0, len(rawSegs))
	for i, seg := range rawSegs {
		if seg == "" {
			continue
		}
		val := seg
		switch seg {
		case "{int}":
			val = "10086"
		case "{timestamp}":
			val = "1732590000000"
		case "{uuid}":
			val = "550e8400-e29b-41d4-a716-446655440000"
		case "{hash}":
			val = "d41d8cd98f00b204e9800998ecf8427e"
		case "{date}":
			val = "2026-11-26"
		case "{param}":
			val = "sample"
		}
		if spec.Location == LocPath && i == spec.SegmentIndex {
			val = rawValue
		} else if spec.Location == LocMatrix && i == spec.SegmentIndex {
			val = val + ";" + spec.ParamName + "=" + rawValue
		} else if spec.Location == LocMatrixPos && i == spec.SegmentIndex {
			pos := parseMatrixPosIndex(spec.ParamName)
			for p := 1; p < pos; p++ {
				val += ";v"
			}
			val = val + ";" + rawValue
		}
		outSegs = append(outSegs, val)
	}
	path := "/" + strings.Join(outSegs, "/")
	query := ""
	if spec.Location == LocQuery {
		query = spec.ParamName + "=" + rawValue
	}
	return path, query
}

func suffixQuery(q string) string {
	if q == "" {
		return ""
	}
	return "?" + q
}

func buildPathMatchers(canonPath string) (exactRegex string, globs []string, staticHint string) {
	if canonPath == "/" {
		return `^/(?:;[^/]*)?$`, []string{"/", "/;*"}, "/"
	}
	rawSegs := strings.Split(strings.Trim(canonPath, "/"), "/")
	rxParts := make([]string, 0, len(rawSegs))
	globParts := make([]string, 0, len(rawSegs))
	for _, seg := range rawSegs {
		if seg == "" {
			continue
		}
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			rxParts = append(rxParts, `[^/;]+(?:;[^/]*)?`)
			globParts = append(globParts, "*")
		} else {
			rxParts = append(rxParts, regexp.QuoteMeta(seg)+`(?:;[^/]*)?`)
			globParts = append(globParts, seg)
			if len(seg) > len(staticHint) {
				staticHint = seg
			}
		}
	}
	exactRegex = `^/` + strings.Join(rxParts, `/`) + `/?$`
	g := `/` + strings.Join(globParts, `/`)
	globs = []string{g}
	if !strings.HasSuffix(g, "*") {
		globs = append(globs, g+";*")
	}
	return exactRegex, globs, staticHint
}

func segmentPrefixRegex(canonPath string, segIdx int) string {
	rawSegs := strings.Split(strings.Trim(canonPath, "/"), "/")
	if segIdx <= 0 || len(rawSegs) == 0 {
		return `/`
	}
	parts := make([]string, 0, segIdx)
	for i := 0; i < segIdx && i < len(rawSegs); i++ {
		seg := rawSegs[i]
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			parts = append(parts, `[^/;]+(?:;[^/]*)?`)
		} else {
			parts = append(parts, regexp.QuoteMeta(seg)+`(?:;[^/]*)?`)
		}
	}
	return `/` + strings.Join(parts, `/`) + `/`
}

func parseMatrixPosIndex(name string) int {
	trimmed := strings.TrimPrefix(name, "semi[")
	trimmed = strings.TrimSuffix(trimmed, "]")
	if n, err := strconv.Atoi(trimmed); err == nil && n >= 1 {
		return n
	}
	return 1
}

func isPrintableASCIIParam(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x21 || name[i] > 0x7e {
			return false
		}
	}
	return true
}

// nonTargetDelimitedTokenRE2 builds a deterministic linear-time RE2 expression matching
// any delimited token (not containing delim or extraExcluded bytes) that does NOT start
// with keyEq (e.g. "page="). This eliminates PCRE negative lookahead (?!...) while still
// catching HTTP Parameter Pollution (e.g. ?page=1&page=1' OR '1'='1).
func nonTargetDelimitedTokenRE2(keyEq string, delim byte, extraExcluded string) string {
	exclTail := fmt.Sprintf(`\x%02x`, delim)
	for i := 0; i < len(extraExcluded); i++ {
		exclTail += fmt.Sprintf(`\x%02x`, extraExcluded[i])
	}
	tailStar := `[^` + exclTail + `]*`

	branches := make([]string, 0, len(keyEq)*2+1)
	branches = append(branches, "") // empty segment (e.g. empty query or trailing delimiter)
	for i := 0; i < len(keyEq); i++ {
		prefix := regexp.QuoteMeta(keyEq[:i])
		if i > 0 {
			branches = append(branches, prefix)
		}
		notChar := fmt.Sprintf(`[^\x%02x%s]`, keyEq[i], exclTail)
		branches = append(branches, prefix+notChar+tailStar)
	}
	return `(?:` + strings.Join(branches, `|`) + `)`
}
