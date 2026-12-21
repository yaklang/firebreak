package firetpl

import (
	"bytes"
	"fmt"
	"sync"
	"sync/atomic"

	pcre2lite "github.com/VillanCh/go-pcre2-lite"
	"github.com/yaklang/yaklang/common/suricata/pcre"
)

const (
	MaxSanitizeReplacements = 128
)

// CompiledRegex wraps go-pcre2-lite with Suricata-grade ReDoS guardrails
// (MatchLimit, DepthLimit, SubjectLimit) shared via yaklang/common/suricata/pcre.
// When constructed via CompilePCRELazy on Edge (after Core validation + .rehs image verification),
// native PCRE2 compilation is deferred via sync.Once until the first candidate hit.
type CompiledRegex struct {
	pattern         string
	caseInsensitive bool
	lazy            bool
	once            sync.Once
	re              *pcre2lite.Regexp
	compileErr      error
	totalErrors     atomic.Uint64
}

func compileNativePCRE(pattern string, caseInsensitive bool) (*pcre2lite.Regexp, error) {
	matchLimit, depthLimit := pcre.GetDefaultMatchLimits()
	re, err := pcre2lite.Compile(pattern, pcre2lite.CompileOptions{
		Caseless:   caseInsensitive,
		DotAll:     true,
		MatchLimit: matchLimit,
		DepthLimit: depthLimit,
	})
	if err != nil {
		return nil, fmt.Errorf("PCRE2 编译失败 (%s)：%w", pattern, err)
	}
	return re, nil
}

// CompilePCRE compiles pattern eagerly using PCRE2-lite with yaklang's bounded limits.
func CompilePCRE(pattern string, caseInsensitive bool) (*CompiledRegex, error) {
	if pattern == "" || len(pattern) > 2048 {
		return nil, fmt.Errorf("PCRE2 表达式长度需要 1–2048 字节")
	}
	re, err := compileNativePCRE(pattern, caseInsensitive)
	if err != nil {
		return nil, err
	}
	return &CompiledRegex{
		pattern:         pattern,
		caseInsensitive: caseInsensitive,
		re:              re,
	}, nil
}

// CompilePCRELazy constructs a CompiledRegex whose underlying PCRE2 automaton is compiled
// lazily on first candidate wakeup, eliminating client-side regex compilation spikes on Edge.
func CompilePCRELazy(pattern string, caseInsensitive bool) (*CompiledRegex, error) {
	if pattern == "" || len(pattern) > 2048 {
		return nil, fmt.Errorf("PCRE2 表达式长度需要 1–2048 字节")
	}
	return &CompiledRegex{
		pattern:         pattern,
		caseInsensitive: caseInsensitive,
		lazy:            true,
	}, nil
}

func (c *CompiledRegex) ensure() (*pcre2lite.Regexp, error) {
	if c == nil {
		return nil, nil
	}
	if !c.lazy {
		return c.re, nil
	}
	c.once.Do(func() {
		c.re, c.compileErr = compileNativePCRE(c.pattern, c.caseInsensitive)
	})
	return c.re, c.compileErr
}

func (c *CompiledRegex) Pattern() string {
	if c == nil {
		return ""
	}
	return c.pattern
}

func (c *CompiledRegex) Match(subject []byte) (bool, error) {
	re, err := c.ensure()
	if err != nil {
		c.totalErrors.Add(1)
		return false, err
	}
	if re == nil {
		return false, nil
	}
	if len(subject) > pcre.DefaultSubjectLimit {
		return false, pcre.ErrSubjectLimit
	}
	ok, err := re.Match(subject)
	if err != nil {
		c.totalErrors.Add(1)
		return false, err
	}
	return ok, nil
}

func (c *CompiledRegex) MatchString(subject string) (bool, error) {
	return c.Match([]byte(subject))
}

func (c *CompiledRegex) FindSpan(subject []byte) (matched bool, start, end int, err error) {
	re, err := c.ensure()
	if err != nil {
		c.totalErrors.Add(1)
		return false, 0, 0, err
	}
	if re == nil {
		return false, 0, 0, nil
	}
	if len(subject) > pcre.DefaultSubjectLimit {
		return false, 0, 0, pcre.ErrSubjectLimit
	}
	m, err := re.Find(subject, 0)
	if err != nil {
		c.totalErrors.Add(1)
		return false, 0, 0, err
	}
	if m == nil || len(m.Groups) == 0 || m.Groups[0].IsUnset() {
		return false, 0, 0, nil
	}
	return true, m.Groups[0].Start, m.Groups[0].End, nil
}

func (c *CompiledRegex) FindSubmatch(subject []byte, group int) (string, bool, error) {
	re, err := c.ensure()
	if err != nil {
		c.totalErrors.Add(1)
		return "", false, err
	}
	if re == nil {
		return "", false, nil
	}
	if len(subject) > pcre.DefaultSubjectLimit {
		return "", false, pcre.ErrSubjectLimit
	}
	m, err := re.Find(subject, 0)
	if err != nil {
		c.totalErrors.Add(1)
		return "", false, err
	}
	if m == nil {
		return "", false, nil
	}
	if group < 0 {
		group = 0
	}
	if group >= len(m.Groups) || m.Groups[group].IsUnset() {
		return "", false, nil
	}
	return m.GroupString(group), true, nil
}

// ReplaceAll replaces up to MaxSanitizeReplacements non-overlapping matches in subject.
func (c *CompiledRegex) ReplaceAll(subject, repl []byte) ([]byte, int, error) {
	if c == nil || len(subject) == 0 {
		return subject, 0, nil
	}
	re, err := c.ensure()
	if err != nil {
		c.totalErrors.Add(1)
		return subject, 0, err
	}
	if re == nil {
		return subject, 0, nil
	}
	if len(subject) > pcre.DefaultSubjectLimit {
		return subject, 0, pcre.ErrSubjectLimit
	}
	matches, err := re.FindAll(subject, MaxSanitizeReplacements+1)
	if err != nil {
		c.totalErrors.Add(1)
		return subject, 0, err
	}
	if len(matches) == 0 {
		return subject, 0, nil
	}
	limit := min(len(matches), MaxSanitizeReplacements)
	var out bytes.Buffer
	out.Grow(len(subject))
	cursor := 0
	replaced := 0
	for i := 0; i < limit; i++ {
		if len(matches[i].Groups) == 0 || matches[i].Groups[0].IsUnset() {
			continue
		}
		span := matches[i].Groups[0]
		if span.Start < cursor || span.End > len(subject) {
			continue
		}
		out.Write(subject[cursor:span.Start])
		out.Write(repl)
		cursor = span.End
		replaced++
	}
	out.Write(subject[cursor:])
	return out.Bytes(), replaced, nil
}

func (c *CompiledRegex) Errors() uint64 {
	if c == nil {
		return 0
	}
	return c.totalErrors.Load()
}
