package community

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (c *consoleTest) recoveryCode() (string, string) {
	c.t.Helper()
	raw := c.call("", "recovery", struct{}{}, 200)
	var response struct {
		File      string
		ExpiresAt int64
	}
	if json.Unmarshal(raw, &response) != nil || filepath.Base(response.File) != response.File || time.UnixMilli(response.ExpiresAt).Before(time.Now()) {
		c.t.Fatal("invalid recovery file reference")
	}
	path := filepath.Join(c.Directory, response.File)
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm()&0077 != 0 {
		c.t.Fatal("expected recovery file readable by owner only")
	}
	b, err := os.ReadFile(path)
	code := strings.TrimSpace(string(b))
	if err != nil || len(code) != 64 || code == c.Token || bytes.Contains(raw, []byte(code)) || bytes.Contains(raw, []byte(c.Token)) {
		c.t.Fatal("invalid recovery code or secret exposed by the API")
	}
	return path, code
}

func TestAccountLoginAndFileRecovery(t *testing.T) {
	c := openTestConsole(t, t.TempDir())
	checkState := func(want bool) {
		t.Helper()
		var state loginState
		raw := c.call("", "login-state", nil, 200)
		if json.Unmarshal(raw, &state) != nil || state.HasAccounts != want || state.HasAdmin != want || bytes.Contains(raw, []byte(c.Token)) {
			t.Fatal("incorrect login state")
		}
	}
	checkState(false)
	c.call("", "recovery", struct{}{}, 409)
	pwd, next := secret(), secret()
	session := c.readSession(c.call("", "setup", c.beginSetup(pwd), 200))
	checkState(true)
	c.call("", "login", map[string]string{"token": c.Token}, 409)
	c.call(session, "user", map[string]string{"action": "add", "name": "viewer", "role": "monitor", "password": secret()}, 200)
	path, code := c.recoveryCode()
	again, _ := c.recoveryCode()
	if path != again {
		t.Fatal("another tab invalidated recovery")
	}
	c.call("", "recovery/verify", map[string]string{"name": "admin", "code": c.Token}, 400)
	c.call("", "recovery/verify", map[string]string{"name": "viewer", "code": code}, 400)
	proof := map[string]string{"name": "admin", "code": code}
	q := c.setupForm(c.call("", "recovery/verify", proof, 200), next, true)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("recovery file not removed")
	}
	c.call("", "recovery/verify", proof, 410)
	c.call(code, "users", nil, 401)
	c.call(q["setupToken"], "users", nil, 401)
	c.call(session, "users", nil, 200)
	raw := c.call("", "setup", q, 200)
	if bytes.Contains(raw, []byte("session")) || !bytes.Contains(raw, []byte(`"passwordReset":true`)) {
		t.Fatal("password reset must return to login")
	}
	c.call("", "setup", q, 410)
	c.call(session, "users", nil, 401)
	c.call("", "login", map[string]string{"name": "admin", "password": pwd}, 401)
	admin := c.login(map[string]string{"name": "admin", "password": next})
	c.call(admin, "users", nil, 200)
	c.call("", "login", map[string]string{"token": c.Token}, 409)
}

func TestExpiredAndRevokedRecovery(t *testing.T) {
	c := newTestConsole(t, t.TempDir())
	path, code := c.recoveryCode()
	c.srv.auth.Lock()
	c.srv.recovery.deadline = time.Now().Add(-time.Minute)
	c.srv.auth.Unlock()
	c.call("", "recovery/verify", map[string]string{"name": "admin", "code": code}, 410)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("expired file retained")
	}
	path, code = c.recoveryCode()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	c.call("", "recovery/verify", map[string]string{"name": "admin", "code": code}, 410)
	_, code = c.recoveryCode()
	reset := c.setupForm(c.call("", "recovery/verify", map[string]string{"name": "admin", "code": code}, 200), secret(), true)
	newPassword := secret()
	c.call(c.admin, "user", map[string]string{"action": "update", "name": "admin", "role": "admin", "password": newPassword}, 200)
	c.call("", "setup", reset, 410)
	c.login(map[string]string{"name": "admin", "password": newPassword})
}
