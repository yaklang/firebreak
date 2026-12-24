//go:build windows

package admission

import "errors"

func trustedRootExecutable(string) error { return errors.New("Windows 不支持自动 Nginx 上线") }

func preserveOwner(source, target string) error {
	return errors.New("自动 Nginx 上线当前需要 Unix 文件原子替换语义")
}
