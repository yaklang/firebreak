package community

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/yaklang/fastgocaptcha"
	"golang.org/x/crypto/bcrypt"
)

// A bootstrap grant never enters sessions. Its secret is only sent in JSON,
// separate from the public, single-use image ID. All setup state is under auth.
type adminSetup struct {
	name     string
	reset    bool
	deadline time.Time
	attempts int
	imageID  string
	image    *fastgocaptcha.Data
}

type loginState struct {
	HasAccounts bool `json:"hasAccounts"`
	HasAdmin    bool `json:"hasAdmin"`
}

func (s *server) loginState() (loginState, error) {
	var state loginState
	err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM users), EXISTS(SELECT 1 FROM users WHERE role='admin')").Scan(&state.HasAccounts, &state.HasAdmin)
	return state, err
}

func hashPassword(password string) ([]byte, error) {
	if len(password) < 12 || len(password) > 72 || strings.TrimSpace(password) == "" {
		return nil, errors.New("密码需要 12 至 72 字节，不能全为空格")
	}
	return bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
}

func (p *adminSetup) newCaptcha() error {
	img, err := fastgocaptcha.NewText(112, 40, fastgocaptcha.TextOptions{Length: 5, Alphabet: "0123456789"})
	if err != nil {
		return err
	}
	p.imageID, p.image = secret(), img
	return nil
}

func (s *server) beginSetup(w http.ResponseWriter, resetName string) {
	now := time.Now()
	for key, p := range s.setups {
		if !now.Before(p.deadline) {
			delete(s.setups, key)
		}
	}
	if len(s.setups) >= 16 {
		fail(w, 429, "初始化请求过多，请稍后再试")
		return
	}
	p := &adminSetup{name: resetName, reset: resetName != "", deadline: now.Add(5 * time.Minute)}
	if !p.reset {
		// Older installations allowed token-only administration and arbitrary
		// monitor names. Do not replace or elevate an existing "admin" monitor.
		users, err := s.users()
		if err != nil {
			fail(w, 500, "无法读取本机用户")
			return
		}
		taken := make(map[string]bool, len(users))
		for _, u := range users {
			taken[u.Name] = true
		}
		p.name = "admin"
		for n := 2; taken[p.name]; n++ {
			p.name = fmt.Sprintf("admin-%d", n)
		}
	}
	if err := p.newCaptcha(); err != nil {
		fail(w, 500, "生成验证码失败，请重试")
		return
	}
	if s.setups == nil {
		s.setups = make(map[string]*adminSetup)
	}
	key := secret()
	s.setups[key] = p
	jsonOut(w, 200, map[string]any{"setupRequired": true, "setupToken": key, "adminName": p.name, "reset": p.reset, "captchaId": p.imageID})
}

func (s *server) pendingSetup(w http.ResponseWriter, key string) *adminSetup {
	p := s.setups[key]
	if p == nil || !time.Now().Before(p.deadline) {
		delete(s.setups, key)
		fail(w, 410, "验证已失效，请重新开始")
		return nil
	}
	return p
}

func (s *server) captchaImage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var img *fastgocaptcha.Data
	s.auth.Lock()
	for _, p := range s.setups {
		if id == p.imageID && time.Now().Before(p.deadline) {
			img = p.image
			break
		}
	}
	s.auth.Unlock()
	if img == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "image/png")
	_ = img.WriteImage(w)
}

func (s *server) refreshCaptcha(w http.ResponseWriter, r *http.Request) {
	var q struct{ SetupToken string }
	if !decode(w, r, &q) {
		return
	}
	s.auth.Lock()
	defer s.auth.Unlock()
	p := s.pendingSetup(w, q.SetupToken)
	if p == nil {
		return
	}
	if err := p.newCaptcha(); err != nil {
		fail(w, 500, "生成验证码失败，请重试")
		return
	}
	jsonOut(w, 200, map[string]string{"captchaId": p.imageID})
}

func (s *server) finishSetup(w http.ResponseWriter, r *http.Request) {
	var q struct{ SetupToken, CaptchaID, Captcha, Password, ConfirmPassword string }
	if !decode(w, r, &q) {
		return
	}
	s.auth.Lock()
	defer s.auth.Unlock()
	p := s.pendingSetup(w, q.SetupToken)
	if p == nil {
		return
	}
	if q.Password != q.ConfirmPassword {
		fail(w, 400, "两次输入的密码不一致")
		return
	}
	if p.image == nil || p.imageID != q.CaptchaID {
		fail(w, 400, "验证码已失效，请换一张")
		return
	}
	img := p.image
	p.image = nil
	if !img.Verify(strings.TrimSpace(q.Captcha), false) {
		p.attempts++
		if p.attempts >= 5 {
			delete(s.setups, q.SetupToken)
			fail(w, 410, "验证码错误次数过多，请重新开始")
			return
		}
		fail(w, 400, "验证码错误，请重新输入")
		return
	}
	hash, err := hashPassword(q.Password)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if p.reset {
		result, err := s.db.ExecContext(r.Context(), "UPDATE users SET hash=? WHERE name=? AND role='admin'", hash, p.name)
		if err != nil {
			fail(w, 500, "保存失败，请重新验证")
			return
		}
		s.revokeUser(p.name)
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			fail(w, 409, "管理员账号已变更，请重新开始")
			return
		}
		s.failures, s.retry = 0, time.Time{}
		jsonOut(w, 200, map[string]bool{"passwordReset": true})
		return
	}
	// Enforce first creation in the same SQLite statement as the write.
	// A stale tab must never be able to replace an existing account.
	result, err := s.db.ExecContext(r.Context(), "INSERT INTO users(name,role,hash) SELECT ?,'admin',? WHERE NOT EXISTS (SELECT 1 FROM users WHERE role='admin')", p.name, hash)
	if err != nil {
		fail(w, 500, "无法创建管理员，请检查本机数据库后重新登录")
		return
	}
	s.setups = nil
	s.clearRecovery()
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		fail(w, 409, "本机已完成初始化，请重新登录")
		return
	}
	s.failures, s.retry = 0, time.Time{}
	s.issueSession(w, user{p.name, "admin"})
}
