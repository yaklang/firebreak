package community

import (
	"crypto/subtle"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Only one owner-readable file is active at a time. Its name is public to
// loopback clients. The code never leaves the data directory in an API response.
type recoveryFile struct {
	path     string
	code     string
	deadline time.Time
	timer    *time.Timer
}

// All access to recovery is serialized by auth. Deleting the file cancels it.
func (s *server) clearRecovery() {
	if f := s.recovery; f != nil {
		f.timer.Stop()
		_ = os.Remove(f.path)
		s.recovery = nil
	}
}

func (s *server) currentRecovery() *recoveryFile {
	if f := s.recovery; f != nil {
		if _, err := os.Stat(f.path); err != nil || !time.Now().Before(f.deadline) {
			s.clearRecovery()
		}
	}
	return s.recovery
}

func (s *server) requestRecovery(w http.ResponseWriter, r *http.Request) {
	if !decode(w, r, &struct{}{}) {
		return
	}
	s.auth.Lock()
	defer s.auth.Unlock()
	state, err := s.loginState()
	if err != nil {
		fail(w, 500, "无法读取本机账号状态")
		return
	}
	if !state.HasAccounts {
		fail(w, 409, "本机尚未初始化，请先创建管理员")
		return
	}
	f := s.currentRecovery()
	if f == nil {
		file, err := os.CreateTemp(s.Directory, "admin-recovery-*.txt")
		if err != nil {
			fail(w, 500, "写入恢复文件失败，请检查本机数据目录权限")
			return
		}
		f = &recoveryFile{path: file.Name(), code: secret(), deadline: time.Now().Add(5 * time.Minute)}
		_, err = file.WriteString(f.code + "\n")
		if closeErr := file.Close(); err != nil || closeErr != nil {
			_ = os.Remove(f.path)
			fail(w, 500, "写入恢复文件失败，请检查本机数据目录权限")
			return
		}
		s.recovery = f
		f.timer = time.AfterFunc(time.Until(f.deadline), func() {
			s.auth.Lock()
			defer s.auth.Unlock()
			if s.recovery == f {
				s.clearRecovery()
			}
		})
	}
	jsonOut(w, 200, map[string]any{"file": filepath.Base(f.path), "expiresAt": f.deadline.UnixMilli()})
}

func (s *server) verifyRecovery(w http.ResponseWriter, r *http.Request) {
	var q struct{ Name, Code string }
	if !decode(w, r, &q) {
		return
	}
	s.auth.Lock()
	defer s.auth.Unlock()
	f := s.currentRecovery()
	if f == nil {
		fail(w, 410, "恢复码已失效，请重新获取")
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(q.Code)), []byte(f.code)) != 1 {
		fail(w, 400, "恢复码不正确，请核对本机文件")
		return
	}
	state, err := s.loginState()
	if err != nil || !state.HasAccounts {
		fail(w, 409, "本机账号状态已变更，请重新登录")
		return
	}
	var name string
	if state.HasAdmin {
		err = s.db.QueryRow("SELECT name FROM users WHERE name=? AND role='admin'", strings.TrimSpace(q.Name)).Scan(&name)
		if err != nil {
			fail(w, 400, "请检查本机管理员账号")
			return
		}
	}
	// A file proof authorizes a password form, never a console session.
	// A legacy monitor-only install needs to create its first administrator.
	s.clearRecovery()
	s.beginSetup(w, name)
}
