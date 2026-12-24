package community

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	hp "github.com/yaklang/firebreak/internal/honeypot"
	examples "github.com/yaklang/firebreak/internal/legacy"
)

const maxPackage = 8 << 20
const packagePrefix = "pkg:"

// The two HTTP simulations use the enterprise package format without a
// VPN listener or any client-side tools. The other two ZIPs are shared.
//
//go:embed all:builtin
var localWebPackages embed.FS

var builtinPackages = []string{"agent-api-lure", "credential-leak-lure", "vpn-intranet-lure", "agent-preflight-trap"}
var retiredPackages = []string{"service-atlas", "release-archive", "status-preview"}

func builtinPackage(name string) (trapPackage, error) {
	var data []byte
	var err error
	switch name {
	case "agent-api-lure", "credential-leak-lure":
		data, err = hp.HTTPBuiltinArchive(name)
	case "vpn-intranet-lure", "agent-preflight-trap":
		data, err = hp.ArchiveFromFS(localWebPackages, "builtin/"+name)
	default:
		data, err = hp.ArchiveFromFS(examples.Files, name)
	}
	if err != nil {
		return trapPackage{}, err
	}
	p, err := readPackage(data, true)
	if err != nil {
		return trapPackage{}, err
	}
	p.Retired = slices.Contains(retiredPackages, name)
	switch name {
	case "agent-api-lure":
		p.Description = "在 AI 站点说明和 MCP 清单中放置专属链接，追踪接口文档读取、配置导出和诊断探测。"
	case "credential-leak-lure":
		p.Description = "模拟 .env、Git 配置和云元数据，追踪扫描器读取文件后是否继续探测运维接口。"
		// The ZIP retains the enterprise prefix. CE reserves only the
		// exact public path it can check for collisions, also on restore.
		p.Bundle.Decoys = slices.Clone(p.Bundle.Decoys)
		for i := range p.Bundle.Decoys {
			p.Bundle.Decoys[i].Match = "exact"
		}
	}
	return p, nil
}

func (d *managedDecoys) visiblePackages() []trapPackage {
	var out []trapPackage
	active := d.route.Load()
	for _, p := range *d.packages.Load() {
		if !p.Retired || active != nil && slices.ContainsFunc(active.mounts, func(m mount) bool { return m.Kind == p.ID }) {
			out = append(out, p)
		}
	}
	return out
}

type trapPackage struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Builtin     bool         `json:"builtin"`
	Retired     bool         `json:"retired,omitempty"`
	Bundle      *packageInfo `json:"bundle"`
	archive     []byte
	pkg         *hp.Package
}
type packageInfo struct {
	Hash    string          `json:"hash"`
	Size    int             `json:"size"`
	Version string          `json:"version"`
	Assets  []string        `json:"assets"`
	Script  string          `json:"script"`
	Tests   int             `json:"tests"`
	Entry   hp.Entry        `json:"entry"`
	Router  hp.Router       `json:"router"`
	Decoys  []hp.DecoyRoute `json:"decoys"`
}

func readPackage(data []byte, builtin bool) (trapPackage, error) {
	var empty trapPackage
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(reader.File) > 100 || len(data) > maxPackage {
		return empty, errors.New("请上传不超过 8 MiB 的蜜罐 ZIP 包")
	}
	for _, f := range reader.File {
		n := strings.TrimSuffix(f.Name, "/")
		if n == "" || path.Clean(n) != n || strings.ContainsAny(n, ":\\\x00\r\n") || !utf8.ValidString(n) {
			return empty, errors.New("ZIP 文件路径不规范")
		}
	}
	pkg, err := hp.LoadArchive(data)
	if err != nil {
		return empty, err
	}
	m := pkg.Meta
	if issues := m.Validate(); len(issues) > 0 {
		return empty, issues[0]
	}
	if m.VPN != nil && m.VPN.Enabled {
		return empty, errors.New("单站点社区版仅支持 HTTP 蜜罐，不能启用虚拟网络")
	}
	if len(m.Tests) > 64 || len(m.Decoys) > 24 {
		return empty, errors.New("本机最多支持 64 个测试和 24 条诱饵路径")
	}
	return trapPackage{ID: packagePrefix + m.ID, Name: m.Name, Description: m.Description, Builtin: builtin,
		Bundle:  &packageInfo{pkg.Hash, len(data), m.Version, m.Assets, pkg.ScriptName, len(m.Tests), m.Entry, m.Router, m.Decoys},
		archive: data, pkg: pkg}, nil
}
func (d *managedDecoys) packageByID(id string) (trapPackage, bool) {
	if all := d.packages.Load(); all != nil {
		for _, v := range *all {
			if v.ID == id {
				return v, true
			}
		}
	}
	return trapPackage{}, false
}
func (d *managedDecoys) loadPackages() error {
	if _, err := d.db.Exec("CREATE TABLE IF NOT EXISTS trap_packages(id TEXT PRIMARY KEY,hash TEXT NOT NULL,archive BLOB NOT NULL); CREATE TABLE IF NOT EXISTS trap_bindings(path TEXT PRIMARY KEY,options BLOB NOT NULL)"); err != nil {
		return err
	}
	var all []trapPackage
	for _, name := range slices.Concat(builtinPackages, retiredPackages) {
		p, err := builtinPackage(name)
		if err != nil {
			return err
		}
		all = append(all, p)
	}
	rows, err := d.db.Query("SELECT id,hash,archive FROM trap_packages ORDER BY rowid")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var data []byte
		var id, hash string
		if err = rows.Scan(&id, &hash, &data); err != nil {
			return err
		}
		v, err := readPackage(data, false)
		if err != nil {
			return err
		}
		if v.ID != id || hash != v.Bundle.Hash {
			return errors.New("本机蜜罐包标识或哈希冲突")
		}
		// A local ZIP installed before the upgrade owns its ID. Never
		// overwrite a running user script or give it built-in trust.
		if i := slices.IndexFunc(all, func(p trapPackage) bool { return p.ID == id }); i >= 0 {
			all[i] = v
		} else {
			all = append(all, v)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	d.packages.Store(&all)
	return nil
}

// Installing a ZIP does not grant code execution privileges. Trust follows
// reviewed script bytes, independently of changes to assets and routing.
func (d *managedDecoys) trustedCode(p trapPackage) (string, bool) {
	h := sha256.Sum256(p.pkg.Script)
	hash := hex.EncodeToString(h[:])
	for _, t := range *d.packages.Load() {
		if t.Builtin && !p.pkg.Bytecode && bytes.Equal(p.pkg.Script, t.pkg.Script) {
			return hash, true
		}
	}
	if d.trustDir != "" {
		raw, err := os.ReadFile(filepath.Join(d.trustDir, "trusted-honeypots.sha256"))
		if err == nil && slices.Contains(strings.Fields(string(raw)), hash) {
			return hash, true
		}
	}
	return hash, false
}
func (s *server) importPackage(ctx context.Context, w http.ResponseWriter, r *http.Request) (any, error) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPackage))
	if err != nil {
		return nil, errors.New("蜜罐包最多 8 MiB")
	}
	p, err := readPackage(data, false)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	digest, trusted := s.decoys.trustedCode(p)
	if q.Get("action") == "inspect" {
		return map[string]any{"package": p, "scriptHash": digest, "trusted": trusted}, nil
	}
	if q.Get("hash") != p.Bundle.Hash || !trusted {
		return nil, errors.New("文件有变动或该 Yak 脚本未经本机信任，请核对脚本指纹")
	}
	if q.Get("action") != "validate" && q.Get("action") != "install" {
		return nil, errors.New("请选择验证或安装")
	}
	report, err := hp.ValidateLoaded(p.pkg)
	if err != nil {
		return nil, err
	}
	if !report.Valid || q.Get("action") == "validate" {
		return report, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all := slices.Clone(*s.decoys.packages.Load())
	i := slices.IndexFunc(all, func(v trapPackage) bool { return p.ID == v.ID })
	if err = s.checkPackageChange(p.ID, q.Get("previous"), i, all); err != nil {
		return nil, err
	}
	if i < 0 {
		installed := 0
		for _, item := range all {
			if !item.Builtin {
				installed++
			}
		}
		if installed >= maxCustomTraps {
			return nil, errors.New("本机最多安装 24 个自定义包")
		}
		all = append(all, p)
	} else {
		all[i] = p
	}
	if _, err = s.db.ExecContext(ctx, "INSERT OR REPLACE INTO trap_packages(id,hash,archive) VALUES(?,?,?)", p.ID, p.Bundle.Hash, p.archive); err != nil {
		return nil, err
	}
	s.decoys.packages.Store(&all)
	return report, nil
}
func (s *server) checkPackageChange(id, previous string, i int, all []trapPackage) error {
	if i < 0 {
		if previous != "" {
			return errors.New("原安装包已移除，请刷新")
		}
		return nil
	}
	if all[i].Builtin {
		return errors.New("内置包不能覆盖，请更改 meta.json 的 id 后另存")
	}
	if all[i].Bundle.Hash != previous {
		return errors.New("同 ID 的蜜罐包已变更，请重新核对版本")
	}
	for _, m := range s.decoys.route.Load().mounts {
		if m.Kind == id {
			return errors.New("蜜罐正在使用，请先卸载挂载或另存副本")
		}
	}
	return nil
}
func (s *server) removePackage(ctx context.Context, id, hash string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := slices.Clone(*s.decoys.packages.Load())
	i := slices.IndexFunc(all, func(v trapPackage) bool { return id == v.ID })
	if i < 0 {
		return nil, errors.New("未找到蜜罐包")
	}
	if err := s.checkPackageChange(id, hash, i, all); err != nil {
		return nil, err
	}
	name := strings.TrimPrefix(id, packagePrefix)
	if slices.Contains(builtinPackages, name) || slices.Contains(retiredPackages, name) {
		restored, err := builtinPackage(name)
		if err != nil {
			return nil, err
		}
		all[i] = restored
	} else {
		all = slices.Delete(all, i, i+1)
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM trap_packages WHERE id=?", id); err != nil {
		return nil, err
	}
	s.decoys.packages.Store(&all)
	return true, nil
}
