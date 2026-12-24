//go:build !windows

package admission

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// A root agent must not elevate a user-owned executable observed in inventory.
// Check parents too: replacing a binary through a writable directory is enough.
func trustedRootExecutable(binary string) error {
	path, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return err
	}
	for {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("root Edge 不能执行非 root 所有或可被其他用户修改的 Nginx 路径：%s", path)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}

func preserveOwner(source, target string) error {
	info, e := os.Stat(source)
	if e != nil {
		return e
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return os.Chown(target, int(stat.Uid), int(stat.Gid))
	}
	return nil
}
