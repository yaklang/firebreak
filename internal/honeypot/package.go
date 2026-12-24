package honeypot

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	maxMetaBytes    = 1 << 20
	maxScriptBytes  = 256 << 10
	maxAssetBytes   = 4 << 20
	maxTotalBytes   = 16 << 20
	maxAssetCount   = 64
	maxArchiveBytes = 8 << 20
)

// Package is a validated fixed filesystem. Script is either UTF-8 Yak source
// (honeypot.yak) or compiled bytecode (honeypot.yakc).
type Package struct {
	Meta       Meta
	MetaJSON   []byte
	Script     []byte
	ScriptName string
	Bytecode   bool
	Assets     map[string][]byte
	Hash       string
	Size       int64
	Root       string
}

func (p *Package) Asset(name string) ([]byte, bool) {
	name = strings.TrimPrefix(strings.TrimSpace(name), "/")
	if !strings.HasPrefix(name, "assets/") {
		name = "assets/" + name
	}
	data, ok := p.Assets[name]
	return data, ok
}

// LoadPackage reads either a fixed directory or a .fbh zip archive.
func LoadPackage(location string) (*Package, error) {
	info, err := os.Stat(location)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return loadDirectory(location)
	}
	return loadArchive(location)
}

func loadDirectory(root string) (*Package, error) {
	pkg := &Package{Assets: map[string][]byte{}, Root: root}
	var total int64
	err := filepath.WalkDir(root, func(current string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, current)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("蜜罐包不允许符号链接：%s", rel)
		}
		if entry.IsDir() {
			if rel != "assets" && !strings.HasPrefix(rel, "assets/") {
				return fmt.Errorf("蜜罐包根目录不允许目录：%s", rel)
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("蜜罐包只允许普通文件：%s", rel)
		}
		data, err := os.ReadFile(current)
		if err != nil {
			return err
		}
		total += int64(len(data))
		if total > maxTotalBytes {
			return errors.New("蜜罐包解压后超过 16 MiB")
		}
		return addPackageFile(pkg, rel, data)
	})
	if err != nil {
		return nil, err
	}
	if err := finalizePackage(pkg); err != nil {
		return nil, err
	}
	return pkg, nil
}

func loadArchive(location string) (*Package, error) {
	info, err := os.Stat(location)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxArchiveBytes {
		return nil, errors.New("蜜罐包超过 8 MiB")
	}
	data, err := os.ReadFile(location)
	if err != nil {
		return nil, err
	}
	pkg, err := LoadArchive(data)
	if err != nil {
		return nil, err
	}
	pkg.Root = location
	return pkg, nil
}

// LoadArchive validates the fixed filesystem and computes the content hash
// used by Edge installation. It does not execute the package script.
func LoadArchive(data []byte) (*Package, error) {
	if len(data) > maxArchiveBytes {
		return nil, errors.New("蜜罐包超过 8 MiB")
	}
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("蜜罐包不是有效的 zip：%w", err)
	}
	pkg := &Package{Assets: map[string][]byte{}}
	var total int64
	seen := map[string]bool{}
	for _, file := range reader.File {
		name := path.Clean(file.Name)
		if name == "." || strings.HasPrefix(name, "/") || strings.Contains(name, `\`) || strings.HasPrefix(name, "../") || strings.Contains(name, "/../") {
			return nil, fmt.Errorf("蜜罐包包含不安全路径：%s", file.Name)
		}
		if file.FileInfo().Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("蜜罐包不允许符号链接：%s", name)
		}
		if file.FileInfo().IsDir() {
			if name != "assets" && !strings.HasPrefix(name, "assets/") {
				return nil, fmt.Errorf("蜜罐包根目录不允许目录：%s", name)
			}
			continue
		}
		if seen[name] {
			return nil, fmt.Errorf("蜜罐包包含重复文件：%s", name)
		}
		seen[name] = true
		if file.UncompressedSize64 > maxAssetBytes {
			return nil, fmt.Errorf("蜜罐包文件超过 4 MiB：%s", name)
		}
		rc, err := file.Open()
		if err != nil {
			return nil, err
		}
		content, err := io.ReadAll(io.LimitReader(rc, maxAssetBytes+1))
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		if len(content) > maxAssetBytes {
			return nil, fmt.Errorf("蜜罐包文件超过 4 MiB：%s", name)
		}
		total += int64(len(content))
		if total > maxTotalBytes {
			return nil, errors.New("蜜罐包解压后超过 16 MiB")
		}
		if err := addPackageFile(pkg, name, content); err != nil {
			return nil, err
		}
	}
	if err := finalizePackage(pkg); err != nil {
		return nil, err
	}
	return pkg, nil
}

func addPackageFile(pkg *Package, name string, data []byte) error {
	switch {
	case name == "meta.json":
		if len(data) > maxMetaBytes {
			return errors.New("meta.json 超过 1 MiB")
		}
		pkg.MetaJSON = data
	case name == "honeypot.yak":
		if len(data) > maxScriptBytes {
			return errors.New("honeypot.yak 超过 256 KiB")
		}
		if pkg.Script != nil {
			return errors.New("蜜罐包只能包含 honeypot.yak 或 honeypot.yakc 之一")
		}
		pkg.Script = data
		pkg.ScriptName = name
	case name == "honeypot.yakc":
		if len(data) > maxScriptBytes {
			return errors.New("honeypot.yakc 超过 256 KiB")
		}
		if pkg.Script != nil {
			return errors.New("蜜罐包只能包含 honeypot.yak 或 honeypot.yakc 之一")
		}
		pkg.Script = data
		pkg.ScriptName = name
		pkg.Bytecode = true
	case name == "README.md":
		// Documentation is allowed but excluded from the package hash.
	case strings.HasPrefix(name, "assets/"):
		if len(pkg.Assets) >= maxAssetCount {
			return errors.New("蜜罐包资源超过 64 个")
		}
		if len(data) > maxAssetBytes {
			return fmt.Errorf("资源超过 4 MiB：%s", name)
		}
		pkg.Assets[name] = data
	default:
		return fmt.Errorf("蜜罐包根目录包含未知文件：%s", name)
	}
	return nil
}

func finalizePackage(pkg *Package) error {
	if len(pkg.MetaJSON) == 0 {
		return errors.New("蜜罐包缺少 meta.json")
	}
	if len(pkg.Script) == 0 {
		return errors.New("蜜罐包缺少 honeypot.yak")
	}
	meta, err := ParseMeta(pkg.MetaJSON)
	if err != nil {
		return fmt.Errorf("meta.json 无效：%w", err)
	}
	pkg.Meta = meta
	listed := map[string]bool{}
	for _, name := range meta.Assets {
		listed[name] = true
		if _, ok := pkg.Assets[name]; !ok {
			return fmt.Errorf("meta.assets 声明的资源不存在：%s", name)
		}
	}
	for name := range pkg.Assets {
		if !listed[name] {
			return fmt.Errorf("资源未在 meta.assets 中声明：%s", name)
		}
	}
	pkg.Hash, pkg.Size = packageHash(pkg)
	return nil
}

func packageHash(pkg *Package) (string, int64) {
	h := sha256.New()
	write := func(name string, data []byte) {
		_, _ = io.WriteString(h, name)
		_, _ = h.Write([]byte{0})
		var size [8]byte
		for i := 0; i < 8; i++ {
			size[7-i] = byte(uint64(len(data)) >> (8 * i))
		}
		_, _ = h.Write(size[:])
		_, _ = h.Write(data)
	}
	write("meta.json", pkg.MetaJSON)
	write(pkg.ScriptName, pkg.Script)
	names := make([]string, 0, len(pkg.Assets))
	for name := range pkg.Assets {
		names = append(names, name)
	}
	sort.Strings(names)
	var total int64 = int64(len(pkg.MetaJSON) + len(pkg.Script))
	for _, name := range names {
		write(name, pkg.Assets[name])
		total += int64(len(pkg.Assets[name]))
	}
	return hex.EncodeToString(h.Sum(nil)), total
}

// BuildArchive writes a deterministic .fbh zip from a fixed directory.
func BuildArchive(directory, output string) error {
	pkg, err := loadDirectory(directory)
	if err != nil {
		return err
	}
	names := []string{"meta.json", pkg.ScriptName}
	assetNames := make([]string, 0, len(pkg.Assets))
	for name := range pkg.Assets {
		assetNames = append(assetNames, name)
	}
	sort.Strings(assetNames)
	names = append(names, assetNames...)
	if _, err := os.Stat(filepath.Join(directory, "README.md")); err == nil {
		names = append(names, "README.md")
	}
	file, err := os.Create(output)
	if err != nil {
		return err
	}
	defer file.Close()
	writer := zip.NewWriter(file)
	defer writer.Close()
	stamp := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, name := range names {
		var data []byte
		if name == "meta.json" {
			data = pkg.MetaJSON
		} else if name == pkg.ScriptName {
			data = pkg.Script
		} else if name == "README.md" {
			data, err = os.ReadFile(filepath.Join(directory, "README.md"))
		} else {
			data = pkg.Assets[name]
		}
		if err != nil {
			return err
		}
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetMode(0644)
		header.Modified = stamp
		entry, err := writer.CreateHeader(header)
		if err != nil {
			return err
		}
		if _, err := entry.Write(data); err != nil {
			return err
		}
	}
	return nil
}
