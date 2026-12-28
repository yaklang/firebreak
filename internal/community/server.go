// Package community composes a loopback-only, single-site console.
// The enterprise registration client and remote command transport are not started.
package community

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yaklang/firebreak/contracts"
	"github.com/yaklang/firebreak/edge"
	gateway "github.com/yaklang/firebreak/internal/admission"
	"github.com/yaklang/firebreak/internal/aihub"
	"github.com/yaklang/firebreak/internal/uilang"
	"golang.org/x/crypto/bcrypt"
)

type Console struct{ http.Handler }
type user struct {
	Name string `json:"name"`
	Role string `json:"role"`
}
type session struct {
	user
	deadline time.Time
}
type routingTap interface {
	SetLocalRouting(func(string, string) (bool, bool), func(contracts.Policy, string, http.ResponseWriter, *http.Request) bool)
}
type responseTap interface {
	SetLocalResponses(func(string, string) bool, func(string, string, *http.Response))
}
type server struct {
	executor     *xdrExecutor
	access       ipAccess
	localRouting bool
	edge.LocalContext
	traffic    trafficWindow
	insights   *telemetry
	db         *sql.DB
	sites      *gateway.Manager
	decoys     managedDecoys
	inv        *inventory
	models     sync.Mutex
	reschedule chan struct{}
	ai         aihub.Store
	sessions   map[string]session
	setups     map[string]*adminSetup
	recovery   *recoveryFile
	auth       sync.Mutex
	failures   int
	retry      time.Time
	mu         sync.Mutex
	generation int64
	rules      []customRule
	jobs       chan struct{}
	requests   chan struct{}
	chat       chan struct{}
}

func (console Console) Mount(ctx context.Context, app edge.LocalContext) (http.Handler, func(), error) {
	s, closeFn, err := openServer(ctx, app)
	if err != nil {
		return nil, nil, err
	}
	return s.routes(console.Handler), closeFn, nil
}

func openServer(ctx context.Context, app edge.LocalContext) (*server, func(), error) {
	root, err := filepath.Abs(app.Directory)
	if err != nil {
		return nil, nil, err
	}
	f := filepath.Join(root, "community.sqlite3")
	fd, err := os.OpenFile(f, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, nil, err
	}
	fd.Close()
	db, err := sql.Open("sqlite3", (&url.URL{Scheme: "file", Path: filepath.ToSlash(f)}).String()+"?_journal_mode=WAL&_busy_timeout=2500")
	if err != nil {
		return nil, nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec(`
 CREATE TABLE IF NOT EXISTS reserved_path(id INTEGER PRIMARY KEY CHECK(id=1),plan TEXT NOT NULL,path TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,role TEXT NOT NULL CHECK(role IN ('admin','monitor')),hash BLOB NOT NULL);
 CREATE TABLE IF NOT EXISTS local_rules(id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER,data BLOB);
 CREATE TABLE IF NOT EXISTS ai_routing_settings(id INTEGER PRIMARY KEY,policy TEXT,disable_fallback BOOLEAN,builtin_fallback BOOLEAN,updated_at DATETIME DEFAULT CURRENT_TIMESTAMP);
 INSERT OR IGNORE INTO ai_routing_settings(id,policy,disable_fallback,builtin_fallback) VALUES(1,'performance',1,0);
 UPDATE ai_routing_settings SET policy='performance' WHERE id=1 AND policy='priority';
 CREATE TABLE IF NOT EXISTS ai_model_profiles(id TEXT PRIMARY KEY,profile BLOB,priority INTEGER,sealed_key BLOB,last_test BLOB,updated_at DATETIME DEFAULT CURRENT_TIMESTAMP);
 CREATE TABLE IF NOT EXISTS patrol(id INTEGER PRIMARY KEY,created INTEGER,report TEXT,model TEXT,tokens INTEGER,ok BOOLEAN);
 CREATE TABLE IF NOT EXISTS schedule(id INTEGER PRIMARY KEY,minutes INTEGER);
 INSERT OR IGNORE INTO schedule VALUES(1,0);
 `); err != nil {
		db.Close()
		return nil, nil, err
	}
	s := &server{LocalContext: app, db: db, inv: &inventory{}, sessions: make(map[string]session), ai: aihub.Store{DB: db, KeyDir: root}, reschedule: make(chan struct{}, 1), jobs: make(chan struct{}, 1), requests: make(chan struct{}, 2), chat: make(chan struct{}, 1)}
	if err = s.restoreRules(); err != nil {
		db.Close()
		return nil, nil, err
	}
	if err = s.initAccess(); err != nil {
		db.Close()
		return nil, nil, err
	}
	s.decoys.trustDir = root
	_, s.decoys.responses = any(app.App).(responseTap)
	s.decoys.ban = s.trapBan
	if err = s.decoys.init(db); err != nil {
		db.Close()
		return nil, nil, err
	}
	initialized := false
	defer func() {
		if !initialized {
			s.decoys.stop()
		}
	}()
	s.insights, err = openTelemetry(root)
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	xdr, err := openXDR(root)
	if err != nil {
		s.insights.db.Close()
		db.Close()
		return nil, nil, err
	}
	if xdr != nil {
		s.insights.xdr, s.decoys.xdr = xdr, xdr
		defer func() {
			if !initialized {
				xdr.db.Close()
			}
		}()
	}
	if err = s.openExecutor(xdr); err == nil {
		err = s.openIntel()
	}
	if err != nil {
		s.insights.db.Close()
		db.Close()
		return nil, nil, err
	}
	routing, _ := any(app.App).(routingTap)
	s.localRouting = routing != nil
	if err = s.activateAccess(app.App.Current().Site); err != nil {
		s.insights.db.Close()
		db.Close()
		return nil, nil, err
	}
	tap, _ := any(app.App).(localTap)
	s.insights.connected = tap != nil
	ctx, cancel := context.WithCancel(ctx)
	s.sites, err = gateway.New(ctx, gateway.Options{Directory: filepath.Join(root, "nginx"), Inventory: s.inv, Protection: app.Engine, LocalIPPolicy: s.access.decide, LocalDecoy: s.decoys.serve, LocalWantsEntry: s.decoys.wantsEntry, LocalEntry: s.decoys.inject, LocalAccess: s.insights.access})
	if err != nil {
		cancel()
		s.insights.db.Close()
		db.Close()
		return nil, nil, err
	}
	if s.plan(ctx) != nil && app.App.Current().Site != "" {
		cancel()
		s.sites.Close()
		s.insights.db.Close()
		db.Close()
		return nil, nil, errors.New("已有 Nginx 接入计划，不能同时运行第二个站点")
	}
	if p := s.plan(ctx); p != nil {
		if err = s.activateAccess(p.Domain); err != nil {
			cancel()
			s.sites.Close()
			s.insights.db.Close()
			db.Close()
			return nil, nil, err
		}
	}
	responses, _ := any(app.App).(responseTap)
	if responses != nil {
		responses.SetLocalResponses(func(site, path string) bool { return s.decoys.wantsEntry("manual:"+site, path) }, func(site, ip string, r *http.Response) { s.decoys.inject("manual:"+site, ip, r) })
	}
	if routing != nil {
		routing.SetLocalRouting(s.access.decide, s.decoys.manual)
	}
	var done sync.WaitGroup
	if tap != nil {
		tap.SetLocalObserver(s.insights.access, s.insights.detect)
	}
	packets, _ := any(app.Engine).(packetTap)
	if packets != nil && tap != nil {
		packets.SetLocalSecVecPacketSink(s.insights.capture)
	}
	var stopCollection context.CancelFunc
	if xdr != nil {
		// Keep collecting while the business listener drains on shutdown.
		var collection context.Context
		collection, stopCollection = context.WithCancel(context.WithoutCancel(ctx))
		xdr.expire(time.Now())
		done.Add(2)
		go func() { defer done.Done(); xdr.collect(collection) }()
		go func() { defer done.Done(); xdr.deliver(ctx) }()
	}
	if s.executor != nil {
		done.Add(2)
		go func() { defer done.Done(); s.pollActions(ctx) }()
		go func() { defer done.Done(); s.retryReceipts(ctx) }()
	}
	if s.insights.intel != nil {
		done.Add(1)
		go func() { defer done.Done(); s.pollIntel(ctx) }()
	}
	done.Add(5)
	go func() { defer done.Done(); s.maintainLocal(ctx) }()
	go func() { defer done.Done(); s.insights.run(ctx) }()
	go func() { defer done.Done(); s.sampleTraffic(ctx) }()
	go func() { defer done.Done(); s.ticker(ctx) }()
	go func() { defer done.Done(); s.decoys.writer() }()
	closeFn := func() {
		if responses != nil {
			responses.SetLocalResponses(nil, nil)
		}
		if routing != nil {
			routing.SetLocalRouting(nil, nil)
		}
		if packets != nil && tap != nil {
			packets.SetLocalSecVecPacketSink(nil)
		}
		if tap != nil {
			tap.SetLocalObserver(nil, nil)
		}
		cancel()
		s.auth.Lock()
		s.clearRecovery()
		s.auth.Unlock()
		s.sites.Close()
		s.decoys.stop()
		if stopCollection != nil {
			stopCollection()
		}
		done.Wait()
		if xdr != nil {
			xdr.db.Close()
		}
		db.Close()
	}
	initialized = true
	return s, closeFn, nil
}
func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int, e string) { jsonOut(w, code, map[string]string{"error": e}) }
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10))
	dec.DisallowUnknownFields()
	if media != "application/json" || dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		fail(w, 400, "请检查输入格式与大小")
		return false
	}
	return true
}
func secret() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var q struct{ Name, Password, Token string }
	if !decode(w, r, &q) {
		return
	}
	s.auth.Lock()
	defer s.auth.Unlock()
	state, err := s.loginState()
	if err != nil {
		fail(w, 500, "无法读取本机账号状态")
		return
	}
	// The local management token can only start a completely fresh installation.
	if !state.HasAccounts {
		if q.Token == "" || subtle.ConstantTimeCompare([]byte(s.Token), []byte(q.Token)) != 1 {
			fail(w, 401, "请检查本机管理令牌")
			return
		}
		s.beginSetup(w, "")
		return
	}
	if q.Token != "" {
		fail(w, 409, "本机已有账号，请使用用户名和密码登录")
		return
	}
	if !state.HasAdmin {
		fail(w, 401, "请先通过本机恢复文件创建管理员")
		return
	}
	if time.Now().Before(s.retry) {
		fail(w, 429, "尝试次数过多，请稍后再试")
		return
	}
	var u user
	var h []byte
	err = s.db.QueryRow("SELECT name,role,hash FROM users WHERE name=?", strings.TrimSpace(q.Name)).Scan(&u.Name, &u.Role, &h)
	if err != nil || bcrypt.CompareHashAndPassword(h, []byte(q.Password)) != nil {
		s.failures++
		if s.failures >= 6 {
			s.retry = time.Now().Add(30 * time.Second)
			s.failures = 0
		}
		fail(w, 401, "用户名或密码错误")
		return
	}
	s.failures = 0
	s.issueSession(w, u)
}

// The caller holds auth and has completed login or committed the first admin.
func (s *server) issueSession(w http.ResponseWriter, u user) {
	for k, v := range s.sessions {
		if time.Now().After(v.deadline) {
			delete(s.sessions, k)
		}
	}
	if len(s.sessions) >= 128 {
		fail(w, 429, "本机会话已满")
		return
	}
	id := secret()
	s.sessions[id] = session{u, time.Now().Add(8 * time.Hour)}
	jsonOut(w, 200, map[string]any{"user": u, "session": id})
}
func (s *server) routes(ui http.Handler) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /local/login-state", func(w http.ResponseWriter, r *http.Request) {
		state, err := s.loginState()
		if err != nil {
			fail(w, 500, "无法读取本机账号状态")
			return
		}
		jsonOut(w, 200, state)
	})
	m.HandleFunc("POST /local/login", s.login)
	m.HandleFunc("POST /local/recovery", s.requestRecovery)
	m.HandleFunc("POST /local/recovery/verify", s.verifyRecovery)
	m.HandleFunc("POST /local/setup", s.finishSetup)
	m.HandleFunc("POST /local/setup/captcha", s.refreshCaptcha)
	m.HandleFunc("GET /local/setup/captcha/{id}", s.captchaImage)
	// Only the CLI reads via the owner's token. Web changes must pass session
	// authorization, site checks and plan state below.
	cli := func(w http.ResponseWriter, r *http.Request) {
		if state, err := s.loginState(); err != nil {
			fail(w, 500, "无法读取本机管理员状态")
		} else if !state.HasAdmin {
			fail(w, 403, "请先在本机控制台创建管理员")
		} else {
			s.API.ServeHTTP(w, r)
		}
	}
	m.HandleFunc("GET /api/status", cli)
	m.HandleFunc("GET /api/events", cli)
	m.HandleFunc("/api/", http.NotFound)
	m.HandleFunc("/local/", func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		s.auth.Lock()
		u, found := s.sessions[id]
		if r.URL.Path == "/local/logout" && r.Method == "POST" {
			delete(s.sessions, id)
		}
		s.auth.Unlock()
		if !ok || !found || time.Now().After(u.deadline) {
			fail(w, 401, "请重新登录")
			return
		}
		key := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/local/")
		switch key {
		case "GET trap-overview", "GET traps", "GET mounts", "GET access", "POST captures", "GET status", "GET events", "POST analysis", "POST secvec", "GET rules", "GET patrol", "POST test", "POST rule-test", "POST logout":
		default:
			if u.Role != "admin" {
				fail(w, 403, "监控用户仅可查看和进行离线研判")
				return
			}
		}
		var result any
		var err error
		ctx := r.Context()
		switch key {
		case "POST logout":
			result = true
		case "GET status":
			result = s.status(ctx, u.user)
		case "GET events":
			result, err = s.recent()
		case "GET traps":
			w.Header().Set("Cache-Control", "no-store")
			items := make([]any, 0)
			for _, p := range s.decoys.visiblePackages() {
				items = append(items, p)
			}
			for _, v := range s.decoys.catalog(u.Role == "admin") {
				items = append(items, v)
			}
			result = items
		case "GET package":
			p, ok := s.decoys.packageByID(r.URL.Query().Get("id"))
			if !ok || p.Bundle.Hash != r.URL.Query().Get("hash") {
				fail(w, 404, "请刷新后重试")
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", "attachment; filename="+p.pkg.Meta.ID+".zip")
			_, _ = w.Write(p.archive)
			return
		case "POST package":
			select {
			case s.requests <- struct{}{}:
				defer func() { <-s.requests }()
			default:
				fail(w, 429, "本机正在校验脚本")
				return
			}
			result, err = s.importPackage(ctx, w, r)
		case "POST package-remove":
			var q struct{ ID, Hash string }
			if !decode(w, r, &q) {
				return
			}
			result, err = s.removePackage(ctx, q.ID, q.Hash)
		case "POST trap":
			select {
			case s.requests <- struct{}{}:
				defer func() { <-s.requests }()
			default:
				fail(w, 429, "脚本校验繁忙，请稍后重试")
				return
			}
			var q trapEdit
			if !decode(w, r, &q) {
				return
			}
			result, err = s.editTrap(ctx, q)
		case "GET trap-overview":
			w.Header().Set("Cache-Control", "no-store")
			result, err = s.trapOverview(ctx, r.URL.Query().Get("site"), r.URL.Query().Get("period"), time.Now())
		case "GET mounts":
			result, err = s.mountStats(ctx)
		case "GET access":
			w.Header().Set("Cache-Control", "no-store")
			result, err = s.listAccess(ctx, r.URL.Query().Get("ip"))
		case "POST access":
			var q accessEdit
			if !decode(w, r, &q) {
				return
			}
			result, err = s.editAccess(ctx, q, u.Name)
		case "POST mount":
			var q mountEdit
			if !decode(w, r, &q) {
				return
			}
			result, err = s.changeMount(ctx, q)
		case "POST captures":
			w.Header().Set("Cache-Control", "no-store")
			var q captureQuery
			if !decode(w, r, &q) {
				return
			}
			result, err = s.captures(ctx, q)
		case "POST secvec":
			w.Header().Set("Cache-Control", "no-store")
			var q semanticQuery
			if !decode(w, r, &q) {
				return
			}
			var site string
			if site, err = s.analysisSite(ctx); err == nil {
				result, err = s.insights.semantic(ctx, site, q, u.Role == "admin")
			}
		case "POST analysis":
			var q analysisRequest
			if !decode(w, r, &q) {
				return
			}
			var site string
			if site, err = s.analysisSite(ctx); err == nil {
				result, err = s.insights.query(ctx, site, q)
			}
		case "POST review":
			var q edge.Review
			if !decode(w, r, &q) {
				return
			}
			q.Training = false
			result, err = s.App.Review(q)
		case "POST discover":
			result, err = s.inv.scan(ctx)
		case "POST admission":
			var q change
			if !decode(w, r, &q) {
				return
			}
			result, err = s.changeSite(ctx, q)
		case "GET rules":
			result = s.catalog(u.Role == "admin")
		case "POST rule":
			var q ruleEdit
			if !decode(w, r, &q) {
				return
			}
			result, err = s.changeRule(q)
		case "POST test", "POST rule-test":
			select {
			case s.requests <- struct{}{}:
				defer func() { <-s.requests }()
			default:
				fail(w, 429, "测试繁忙，请稍后再试")
				return
			}
			if key == "POST rule-test" {
				var q ruleTrial
				if !decode(w, r, &q) {
					return
				}
				if q.Source != "" && u.Role != "admin" {
					fail(w, 403, "监控用户仅可测试已有规则")
					return
				}
				result, err = s.tryRule(q)
			} else {
				var q fixture
				if !decode(w, r, &q) {
					return
				}
				result, err = s.test(ctx, q)
			}
		case "GET users":
			result, err = s.users()
		case "POST user":
			var q struct{ Name, Role, Password, Action string }
			if !decode(w, r, &q) {
				return
			}
			err = s.account(u.user, q.Name, q.Role, q.Password, q.Action)
			result = true
		case "GET ai":
			result, err = s.settings(ctx)
		case "POST ai":
			var q aiSettings
			if !decode(w, r, &q) {
				return
			}
			err = s.setModel(ctx, q)
			result = true
		case "GET patrol":
			result, err = s.reports()
		case "POST patrol":
			result, err = s.inspect(ctx, uilang.Request(r.Header.Get("Accept-Language")))
		case "POST ask":
			var q struct{ Messages []aihub.Message }
			if !decode(w, r, &q) {
				return
			}
			result, err = s.answer(ctx, q.Messages, uilang.Request(r.Header.Get("Accept-Language")))
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		jsonOut(w, 200, result)
	})
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method not allowed", 405)
			return
		}
		ui.ServeHTTP(w, r)
	})
	return m
}
func (s *server) users() ([]user, error) {
	rows, err := s.db.Query("SELECT name,role FROM users ORDER BY role,name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []user{}
	for rows.Next() {
		var u user
		if err := rows.Scan(&u.Name, &u.Role); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
func (s *server) account(actor user, name, role, password, action string) error {
	name = strings.TrimSpace(name)
	if name == "" || name == "本机管理员" || len(name) > 60 || strings.ContainsAny(name, " \n\t\r") {
		return errors.New("用户名无效")
	}
	if name == actor.Name && (action == "remove" || role != actor.Role) {
		return errors.New("不能移除或降级当前管理员")
	}
	if action != "remove" && role != "admin" && role != "monitor" {
		return errors.New("请选择管理员或监控用户")
	}
	var hash []byte
	var err error
	if action != "remove" && (password != "" || action == "add") {
		hash, err = hashPassword(password)
		if err != nil {
			return err
		}
	}
	s.auth.Lock()
	defer s.auth.Unlock()
	if action == "remove" || action == "update" && role != "admin" {
		var otherAdmin bool
		if err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM users WHERE role='admin' AND name<>?)", name).Scan(&otherAdmin); err != nil {
			return errors.New("无法读取本机管理员状态")
		}
		if !otherAdmin {
			return errors.New("请至少保留一名本机管理员")
		}
	}
	var result sql.Result
	switch action {
	case "add":
		result, err = s.db.Exec("INSERT INTO users(name,role,hash) VALUES(?,?,?)", name, role, hash)
	case "update":
		result, err = s.db.Exec("UPDATE users SET role=?,hash=coalesce(?,hash) WHERE name=?", role, hash, name)
	case "remove":
		result, err = s.db.Exec("DELETE FROM users WHERE name=?", name)
	default:
		return errors.New("无效操作")
	}
	if err != nil {
		return fmt.Errorf("保存失败，请检查用户名是否重复")
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return errors.New("用户不存在")
	}
	s.revokeUser(name)
	return nil
}

// Password or role changes also invalidate any pending resets for this user.
func (s *server) revokeUser(name string) {
	for k, v := range s.sessions {
		if v.Name == name {
			delete(s.sessions, k)
		}
	}
	for k, v := range s.setups {
		if v.name == name {
			delete(s.setups, k)
		}
	}
	s.clearRecovery()
}
