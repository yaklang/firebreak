package honeypot

import (
	"archive/zip"
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"sync"
	"time"
)

//go:embed all:builtin/agent-api-lure all:builtin/credential-leak-lure
var builtinFS embed.FS

var builtinPackageDirs = []string{
	"builtin/agent-api-lure",
	"builtin/credential-leak-lure",
}

// BuiltinPackage is a FireBreak built-in honeypot package embedded directly in
// the console with deterministic archive bytes and SHA-256 hash.
type BuiltinPackage struct {
	ID      string
	Package *Package
	Archive []byte
}

var (
	builtinOnce     sync.Once
	builtinCached   []BuiltinPackage
	builtinLoadErr  error
	builtinEpochUTC = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

// BuiltinPackages returns all built-in honeypot packages bundled with FireBreak.
// Returned slices and byte buffers are cloned so callers cannot mutate cache state.
func BuiltinPackages() ([]BuiltinPackage, error) {
	builtinOnce.Do(func() {
		out := make([]BuiltinPackage, 0, len(builtinPackageDirs))
		for _, dir := range builtinPackageDirs {
			archive, err := buildArchiveFromFS(builtinFS, dir)
			if err != nil {
				builtinLoadErr = fmt.Errorf("build builtin honeypot %s: %w", dir, err)
				return
			}
			pkg, err := LoadArchive(archive)
			if err != nil {
				builtinLoadErr = fmt.Errorf("load builtin honeypot %s: %w", dir, err)
				return
			}
			out = append(out, BuiltinPackage{
				ID:      pkg.Meta.ID,
				Package: pkg,
				Archive: archive,
			})
		}
		builtinCached = out
	})
	if builtinLoadErr != nil {
		return nil, builtinLoadErr
	}
	res := make([]BuiltinPackage, len(builtinCached))
	for i, item := range builtinCached {
		res[i] = BuiltinPackage{
			ID:      item.ID,
			Package: item.Package,
			Archive: append([]byte(nil), item.Archive...),
		}
	}
	return res, nil
}

func buildArchiveFromFS(fsys fs.FS, root string) ([]byte, error) {
	var files []string
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		files = append(files, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := path.Clean(root) + "/"
	for _, full := range files {
		rel := full
		if len(full) > len(prefix) && full[:len(prefix)] == prefix {
			rel = full[len(prefix):]
		}
		data, err := fs.ReadFile(fsys, full)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		hdr := &zip.FileHeader{
			Name:     rel,
			Method:   zip.Deflate,
			Modified: builtinEpochUTC,
		}
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return nil, err
		}
		if _, err := w.Write(data); err != nil {
			_ = zw.Close()
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
