package discovery

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ReadDir batches avoid filepath.Glob/WalkDir's whole-directory allocation.
// The entry budget is shared across all includes and all configuration inputs.
func (l *loader) directoryEntries(dir string, visit func(os.DirEntry) error) error {
	if err := l.ctx.Err(); err != nil {
		return err
	}
	real, err := l.checked(dir)
	if err != nil {
		return err
	}
	f, err := os.Open(real)
	if err != nil {
		return err
	}
	defer f.Close()
	for {
		if err := l.ctx.Err(); err != nil {
			return err
		}
		if l.options.budget.includeEntries >= l.options.MaxIncludeEntries {
			return errors.New("include directory entry limit exceeded")
		}
		count := min(128, l.options.MaxIncludeEntries-l.options.budget.includeEntries)
		entries, err := f.ReadDir(count)
		for _, e := range entries {
			// A recursive visitor may have consumed the shared allowance since
			// this batch was read. Recheck before every remaining sibling.
			if l.options.budget.includeEntries >= l.options.MaxIncludeEntries {
				return errors.New("include directory entry limit exceeded")
			}
			l.options.budget.includeEntries++
			if e := visit(e); e != nil {
				return e
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
func (l *loader) boundedGlob(pattern string) ([]string, error) {
	if !strings.ContainsAny(pattern, "*?[") {
		if _, err := os.Stat(pattern); err != nil {
			if os.IsNotExist(err) {
				return nil, nil
			}
			return nil, err
		}
		return []string{pattern}, nil
	}
	volume := filepath.VolumeName(pattern)
	rest := strings.TrimPrefix(pattern, volume)
	root := volume + string(filepath.Separator)
	segments := strings.Split(strings.TrimLeft(rest, string(filepath.Separator)), string(filepath.Separator))
	if len(segments) > l.options.MaxDepth+16 {
		return nil, errors.New("include path depth limit exceeded")
	}
	candidates := []string{root}
	for _, part := range segments {
		if _, err := filepath.Match(part, ""); err != nil {
			return nil, err
		}
		var next []string
		for _, dir := range candidates {
			if err := l.ctx.Err(); err != nil {
				return next, err
			}
			if !strings.ContainsAny(part, "*?[") {
				p := filepath.Join(dir, part)
				if _, err := os.Stat(p); err == nil {
					next = append(next, p)
				}
				continue
			}
			err := l.directoryEntries(dir, func(e os.DirEntry) error {
				match, _ := filepath.Match(part, e.Name())
				if match {
					if len(next) >= l.options.MaxFiles {
						return errors.New("include expansion limit exceeded")
					}
					next = append(next, filepath.Join(dir, e.Name()))
				}
				return nil
			})
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return nil, err
			}
		}
		candidates = next
	}
	return candidates, nil
}
func (l *loader) includeDirectory(dir string, depth int, result *[]string) error {
	if depth > l.options.MaxDepth {
		return errors.New("include directory depth limit exceeded")
	}
	return l.directoryEntries(dir, func(e os.DirEntry) error {
		if len(*result) >= l.options.MaxFiles {
			return errors.New("include file limit exceeded")
		}
		name := filepath.Join(dir, e.Name())
		// Directory symlinks are not traversed; file symlinks undergo the same
		// snapshot confinement check as every ordinary included file.
		if e.IsDir() {
			return l.includeDirectory(name, depth+1, result)
		}
		if e.Type()&os.ModeSymlink != 0 {
			real, err := l.checked(name)
			if err != nil {
				return err
			}
			i, err := os.Stat(real)
			if err != nil {
				return err
			}
			if i.IsDir() {
				return nil
			}
		}
		*result = append(*result, name)
		return nil
	})
}
