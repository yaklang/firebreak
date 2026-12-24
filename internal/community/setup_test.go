package community

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Read the expected answer from private test-process memory, never the API.
func (c *consoleTest) beginSetup(password string) map[string]string {
	c.t.Helper()
	return c.setupForm(c.call("", "login", map[string]string{"token": c.Token}, 200), password, false)
}

func (c *consoleTest) setupForm(raw []byte, password string, reset bool) map[string]string {
	c.t.Helper()
	var reply struct {
		Reset                                     bool
		SetupRequired                             bool
		SetupToken, CaptchaID, Session, AdminName string
	}
	if json.Unmarshal(raw, &reply) != nil || !reply.SetupRequired || reply.Reset != reset || reply.Session != "" || reply.SetupToken == "" || reply.CaptchaID == "" || reply.CaptchaID == reply.SetupToken {
		c.t.Fatal("expected a restricted initialization challenge")
	}
	c.srv.auth.Lock()
	defer c.srv.auth.Unlock()
	p := c.srv.setups[reply.SetupToken]
	if p == nil || p.image == nil || p.imageID != reply.CaptchaID || p.name != reply.AdminName {
		c.t.Fatal("missing captcha or incorrect administrator name")
	}
	return map[string]string{"setupToken": reply.SetupToken, "captchaId": reply.CaptchaID, "captcha": p.image.Text, "password": password, "confirmPassword": password}
}

func (c *consoleTest) checkCLI(status int) {
	c.t.Helper()
	for _, path := range []string{"/api/status", "/api/events"} {
		r := httptest.NewRequest("GET", path, nil)
		r.Host, r.RemoteAddr = "127.0.0.1:9080", "127.0.0.1:12345"
		r.Header.Set("Authorization", "Bearer "+c.Token)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != status {
			c.t.Fatalf("unexpected CLI status %s %d", path, w.Code)
		}
	}
}

func TestLegacyMonitorKeepsNameAndPermissions(t *testing.T) {
	c := openTestConsole(t, t.TempDir())
	oldPassword, password := secret(), secret()
	if err := c.srv.account(user{"本机管理员", "admin"}, "admin", "monitor", oldPassword, "add"); err != nil {
		t.Fatal(err)
	}
	monitor := map[string]string{"name": "admin", "password": oldPassword}
	c.call("", "login", monitor, 401)
	c.call("", "login", map[string]string{"token": c.Token}, 409)
	_, code := c.recoveryCode()
	q := c.setupForm(c.call("", "recovery/verify", map[string]string{"code": code}, 200), password, false)
	session := c.readSession(c.call("", "setup", q, 200))
	c.call(session, "users", nil, 200)
	c.call(c.login(monitor), "users", nil, 403)
	c.call(c.login(map[string]string{"name": "admin-2", "password": password}), "users", nil, 200)
}

func TestFirstAdminRequiredAndPersisted(t *testing.T) {
	dir, password := t.TempDir(), secret()
	t.Run("install", func(t *testing.T) {
		c := openTestConsole(t, dir)
		c.call("", "login", map[string]string{"token": secret()}, 401)
		c.call("", "setup", map[string]string{"setupToken": c.Token}, 410)
		c.call("", "setup/captcha", map[string]string{"setupToken": c.Token}, 410)
		q := c.beginSetup(password)
		c.checkCLI(403)
		for _, id := range []string{c.Token, q["setupToken"], q["captchaId"]} {
			c.call(id, "status", nil, 401)
			c.call(id, "user", map[string]string{"action": "add"}, 401)
		}
		if _, err := png.Decode(bytes.NewReader(c.call("", "setup/captcha/"+q["captchaId"], nil, 200))); err != nil {
			t.Fatal(err)
		}
		q["name"] = "other"
		c.call("", "setup", q, 400)
		delete(q, "name")
		q["confirmPassword"] = "mismatch"
		c.call("", "setup", q, 400)
		q["confirmPassword"] = password
		answer := q["captcha"]
		q["captcha"] = ""
		c.call("", "setup", q, 400)
		q["captcha"] = answer
		c.call("", "setup", q, 400)
		c.call("", "setup/captcha/"+q["captchaId"], nil, 404)
		for _, bad := range []string{"short", "            ", secret() + secret()} {
			c.call("", "setup", c.beginSetup(bad), 400)
		}
		if state, err := c.srv.loginState(); err != nil || state.HasAccounts || len(c.srv.sessions) > 0 {
			t.Fatal("invalid setup created a user or session")
		}
		q = c.beginSetup(password)
		session := c.readSession(c.call("", "setup", q, 200))
		c.call("", "setup", q, 410)
		c.call("", "setup/captcha/"+q["captchaId"], nil, 404)
		c.call(session, "users", nil, 200)
		if !bytes.Contains(c.call(session, "status", nil, 200), []byte(`"user":{"name":"admin","role":"admin"}`)) {
			t.Fatal("initial session is not the newly created admin")
		}
		var hash []byte
		if err := c.srv.db.QueryRow("SELECT hash FROM users WHERE name='admin' AND role='admin'").Scan(&hash); err != nil || bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil {
			t.Fatal("missing bcrypt password")
		}
		c.checkCLI(200)
	})
	c := openTestConsole(t, dir)
	c.call("", "login", map[string]string{"name": "admin", "password": secret()}, 401)
	owner := c.login(map[string]string{"name": "admin", "password": password})
	c.call("", "login", map[string]string{"token": c.Token}, 409)
	for _, action := range []string{"remove", "update"} {
		c.call(owner, "user", map[string]string{"action": action, "name": "admin", "role": "monitor"}, 400)
	}
	second := secret()
	c.call(owner, "user", map[string]string{"action": "add", "name": "operator", "role": "admin", "password": second}, 200)
	operator := c.login(map[string]string{"name": "operator", "password": second})
	c.call(operator, "user", map[string]string{"action": "remove", "name": "admin"}, 200)
	c.call("", "login", map[string]string{"token": c.Token}, 409)
	c.call(owner, "status", nil, 401)
	c.call(operator, "users", nil, 200)
}

func TestSetupRefreshExpiryAndConcurrentTabs(t *testing.T) {
	c := openTestConsole(t, t.TempDir())
	q := c.beginSetup(secret())
	key := q["setupToken"]
	for attempt := 1; attempt <= 5; attempt++ {
		var next struct{ CaptchaID string }
		if json.Unmarshal(c.call("", "setup/captcha", map[string]string{"setupToken": key}, 200), &next) != nil || next.CaptchaID == q["captchaId"] {
			t.Fatal("captcha was not rotated")
		}
		c.call("", "setup", q, 400)
		q["captchaId"], q["captcha"] = next.CaptchaID, "invalid"
		status := 400
		if attempt == 5 {
			status = 410
		}
		c.call("", "setup", q, status)
	}
	c.call("", "setup/captcha", map[string]string{"setupToken": key}, 410)
	q = c.beginSetup(secret())
	c.srv.setups[q["setupToken"]].deadline = time.Now().Add(-time.Second)
	c.call("", "setup/captcha/"+q["captchaId"], nil, 404)
	c.call("", "setup", q, 410)

	requests := []map[string]string{c.beginSetup(secret()), c.beginSetup(secret())}
	code := make(chan int, 2)
	for _, input := range requests {
		body, _ := json.Marshal(input)
		go func() {
			r := httptest.NewRequest("POST", "/local/setup", bytes.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			c.ServeHTTP(w, r)
			code <- w.Code
		}()
	}
	a, b := <-code, <-code
	if !(a == 200 && b == 410 || b == 200 && a == 410) || len(c.srv.sessions) != 1 {
		t.Fatalf("expected exactly one setup and one session, got %d and %d", a, b)
	}
}
