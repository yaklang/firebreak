package discovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type loader struct {
	ctx       context.Context
	options   Options
	root      string
	rootInput string
	stack     map[string]bool
	files     map[string]ConfigFile
	total     int64
	reads     int
	findings  []Finding
}

// Shared by every config and service file in one Discover call, including
// repeated includes. A fleet of small entry files cannot reset the I/O budget.
type readBudget struct {
	reads          int
	bytes          int64
	includeEntries int
	references     int
	endpoints      int
	sites          int
	routes         int
	findings       int
	expandedBytes  int
}

func newLoader(ctx context.Context, opts Options) (*loader, error) {
	l := &loader{ctx: ctx, options: defaults(opts), stack: map[string]bool{}, files: map[string]ConfigFile{}}
	if l.options.budget == nil {
		l.options.budget = &readBudget{}
	}
	if opts.Root != "" {
		root, err := filepath.Abs(opts.Root)
		if err != nil {
			return nil, err
		}
		l.rootInput = root
		l.root, err = filepath.EvalSymlinks(root)
		if err != nil {
			return nil, fmt.Errorf("snapshot root: %w", err)
		}
		info, err := os.Stat(l.root)
		if err != nil || !info.IsDir() {
			return nil, errors.New("snapshot root must be a directory")
		}
	}
	return l, nil
}

func (l *loader) issue(code, severity, message string, source Source) {
	if l.options.budget.findings >= 256 {
		return
	}
	l.options.budget.findings++
	if l.options.budget.findings == 256 {
		code, severity, message = "findings_limit", "warning", "Diagnostic limit (256) reached; remaining diagnostics are omitted."
	}
	l.findings = append(l.findings, Finding{code, severity, message, source})
}

func within(root, name string) bool {
	rel, err := filepath.Rel(root, name)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// resolve accepts either a host path inside Root or a path in the snapshot.
func (l *loader) resolve(name, base string) (string, error) {
	if strings.ContainsAny(name, "\x00\r\n") {
		return "", errors.New("invalid configuration path")
	}
	name = filepath.FromSlash(name)
	// Preserve an explicitly supplied path under a symlinked snapshot root.
	// Compare against the caller's root spelling before interpreting absolute
	// Unix names as paths inside the snapshot; confinement is still checked
	// again against the canonical root after resolving symlinks.
	if l.rootInput != "" && filepath.IsAbs(name) && within(l.rootInput, name) {
		rel, _ := filepath.Rel(l.rootInput, name)
		name = filepath.Join(l.root, rel)
	}
	if l.root != "" && strings.HasPrefix(name, string(filepath.Separator)) && !within(l.root, filepath.Clean(name)) {
		name = filepath.Join(l.root, strings.TrimLeft(name, `/\`))
	} else if !filepath.IsAbs(name) {
		if base == "" {
			base = l.root
		} else if l.rootInput != "" && filepath.IsAbs(base) && within(l.rootInput, base) {
			if rel, err := filepath.Rel(l.rootInput, base); err == nil {
				base = filepath.Join(l.root, rel)
			}
		}
		name = filepath.Join(base, name)
	}
	name, err := filepath.Abs(name)
	if err != nil {
		return "", err
	}
	if l.root != "" && !within(l.root, name) {
		return "", errors.New("path escapes snapshot root")
	}
	return name, nil
}

func (l *loader) checked(name string) (string, error) {
	name, err := filepath.EvalSymlinks(name)
	if err != nil {
		return "", err
	}
	if l.root != "" && !within(l.root, name) {
		return "", errors.New("symlink escapes snapshot root")
	}
	return name, nil
}

func (l *loader) display(name string) string {
	if l.root != "" && within(l.root, name) {
		rel, _ := filepath.Rel(l.root, name)
		if rel == "." {
			return "/"
		}
		return "/" + filepath.ToSlash(rel)
	}
	return filepath.ToSlash(name)
}

func (l *loader) read(name string, depth int) ([]byte, string, error) {
	if err := l.ctx.Err(); err != nil {
		return nil, "", err
	}
	if depth > l.options.MaxDepth {
		return nil, "", errors.New("include nesting limit exceeded")
	}
	resolved, err := l.checked(name)
	if err != nil {
		return nil, "", err
	}
	if l.stack[resolved] {
		return nil, "", errors.New("include cycle detected")
	}
	if l.reads >= l.options.MaxFiles {
		return nil, "", errors.New("configuration file limit exceeded")
	}
	if b := l.options.budget; b != nil {
		if b.reads >= l.options.MaxFiles {
			return nil, "", errors.New("global configuration file limit exceeded")
		}
		b.reads++
	}
	l.reads++
	// Reject devices/FIFOs before opening: opening a FIFO can itself block.
	before, err := os.Stat(resolved)
	if err != nil {
		return nil, "", err
	}
	if !before.Mode().IsRegular() {
		return nil, "", errors.New("configuration is not a regular file")
	}
	f, err := os.Open(resolved)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() {
		return nil, "", errors.New("configuration is not a regular file")
	}
	if info.Size() > l.options.MaxFileBytes {
		return nil, "", errors.New("configuration file size limit exceeded")
	}
	if info.Size()+l.total > l.options.MaxTotalBytes {
		return nil, "", errors.New("total configuration size limit exceeded")
	}
	if b := l.options.budget; b != nil && info.Size()+b.bytes > l.options.MaxTotalBytes {
		return nil, "", errors.New("global configuration size limit exceeded")
	}
	data, err := io.ReadAll(io.LimitReader(f, l.options.MaxFileBytes+1))
	if err != nil {
		return nil, "", err
	}
	l.total += int64(len(data))
	if b := l.options.budget; b != nil {
		b.bytes += int64(len(data))
		if b.bytes > l.options.MaxTotalBytes {
			return nil, "", errors.New("global configuration read limit exceeded")
		}
	}
	if int64(len(data)) > l.options.MaxFileBytes || l.total > l.options.MaxTotalBytes {
		return nil, "", errors.New("configuration read limit exceeded")
	}
	hash := sha256.Sum256(data)
	l.files[resolved] = ConfigFile{Path: l.display(name), SHA256: hex.EncodeToString(hash[:]), Bytes: int64(len(data))}
	l.stack[resolved] = true
	return data, resolved, nil
}

func (l *loader) includes(pattern, base string, optional, directories bool, source Source) []string {
	if len(pattern) > 4096 {
		l.issue("include_limit", "error", "Include pattern length limit exceeded.", source)
		return nil
	}
	if strings.Contains(pattern, "$") {
		l.issue("unresolved_include", "warning", "Include contains an unresolved variable; provide a resolved configuration snapshot.", source)
		return nil
	}
	name, err := l.resolve(pattern, base)
	if err != nil {
		l.issue("include_path", "error", err.Error(), source)
		return nil
	}
	// Check the non-glob parent before expansion, including a directory symlink.
	parent := name
	for strings.ContainsAny(parent, "*?[") {
		parent = filepath.Dir(parent)
	}
	if _, err := l.checked(parent); err != nil && !errors.Is(err, fs.ErrNotExist) {
		l.issue("include_path", "error", err.Error(), source)
		return nil
	}
	matches, err := l.boundedGlob(name)
	if err != nil {
		l.issue("include_glob", "error", err.Error(), source)
	}
	if len(matches) == 0 && !optional && !strings.ContainsAny(pattern, "*?[") {
		l.issue("include_missing", "error", "Required included file was not found: "+pattern, source)
	}
	if len(matches) == 0 && !optional && directories {
		if strings.ContainsAny(pattern, "*?[") {
			l.issue("include_missing", "error", "Required Include matched no files: "+pattern, source)
		}
	}
	var result []string
	for _, match := range matches {
		if len(result) >= l.options.MaxFiles {
			l.issue("include_limit", "error", "Include expansion limit exceeded.", source)
			break
		}
		real, err := l.checked(match)
		if err != nil {
			l.issue("include_path", "error", err.Error(), source)
			continue
		}
		info, err := os.Stat(real)
		if err != nil {
			l.issue("include_read", "error", err.Error(), source)
			continue
		}
		if info.IsDir() && directories {
			err = l.includeDirectory(real, 0, &result)
			if err != nil {
				l.issue("include_read", "error", err.Error(), source)
			}
		} else {
			result = append(result, match)
		}
	}
	sort.Strings(result)
	return result
}

func (l *loader) configFiles() []ConfigFile {
	result := make([]ConfigFile, 0, len(l.files))
	for _, f := range l.files {
		result = append(result, f)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result
}
