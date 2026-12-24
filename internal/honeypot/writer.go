package honeypot

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"path"
	"strings"
)

// GuardedWriter buffers a Yak router response and validates it before anything
// reaches the client. A failed router call cannot leak a partial response.
type GuardedWriter struct {
	pkg          *Package
	maxBody      int
	status       int
	headers      http.Header
	body         bytes.Buffer
	assetName    string
	downloadName string
	assetType    string
	assetData    []byte
}

func NewGuardedWriter(pkg *Package, maxBody int) *GuardedWriter {
	if maxBody <= 0 {
		maxBody = DefaultMaxResponseBytes
	}
	return &GuardedWriter{pkg: pkg, maxBody: maxBody, headers: http.Header{}}
}

func (w *GuardedWriter) Header() http.Header { return w.headers }

func (w *GuardedWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *GuardedWriter) Write(data []byte) (int, error) {
	if w.assetName != "" {
		return 0, errors.New("已选择 asset 响应，不能再写 body")
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.body.Len()+len(data) > w.maxBody {
		return 0, fmt.Errorf("响应超过 %d 字节", w.maxBody)
	}
	return w.body.Write(data)
}

func (w *GuardedWriter) WriteAsset(name, contentType string) error {
	return w.selectAsset(name, "", contentType)
}

func (w *GuardedWriter) ServeAsset(name, downloadName, contentType string) error {
	if downloadName != "" && (strings.ContainsAny(downloadName, "/\\\r\n\x00") || len(downloadName) > 200) {
		return errors.New("下载文件名无效")
	}
	return w.selectAsset(name, downloadName, contentType)
}

func (w *GuardedWriter) selectAsset(name, downloadName, contentType string) error {
	if w.body.Len() > 0 {
		return errors.New("已写 body，不能再选择 asset 响应")
	}
	if w.pkg == nil {
		return errors.New("没有可用的蜜罐包")
	}
	data, ok := w.pkg.Asset(name)
	if !ok {
		return fmt.Errorf("asset 不存在：%s", name)
	}
	if len(data) > maxAssetBytes {
		return fmt.Errorf("asset 超过 4 MiB：%s", name)
	}
	if contentType == "" {
		contentType = mime.TypeByExtension(path.Ext(name))
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.assetName = name
	w.downloadName = downloadName
	w.assetType = contentType
	w.assetData = data
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return nil
}

func (w *GuardedWriter) SetCookie(name, value string, maxAge int, httpOnly bool, sameSite string) {
	if name == "" || len(name) > 64 || len(value) > 4096 || strings.ContainsAny(name, "=;\r\n\x00") || strings.ContainsAny(value, ";\r\n\x00") {
		return
	}
	cookie := &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: httpOnly}
	switch strings.ToLower(sameSite) {
	case "strict":
		cookie.SameSite = http.SameSiteStrictMode
	case "lax":
		cookie.SameSite = http.SameSiteLaxMode
	case "none":
		cookie.SameSite = http.SameSiteNoneMode
	}
	w.headers.Add("Set-Cookie", cookie.String())
}

func (w *GuardedWriter) AssetName() string { return w.assetName }

// AssetSHA256 returns the selected asset digest for download evidence.
func (w *GuardedWriter) AssetSHA256() string {
	if w.assetName == "" {
		return ""
	}
	sum := sha256.Sum256(w.assetData)
	return hex.EncodeToString(sum[:])
}

func (w *GuardedWriter) Status() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

func (w *GuardedWriter) Body() []byte { return w.body.Bytes() }

// BodySize returns the number of response bytes, including a selected asset.
func (w *GuardedWriter) BodySize() int {
	if w.assetName != "" {
		return len(w.assetData)
	}
	return w.body.Len()
}

// Flush validates the buffered response and writes it. Any validation error is
// returned before headers are sent, so the caller can substitute a decoy 404.
func (w *GuardedWriter) Flush(dst http.ResponseWriter, request *http.Request) error {
	status := w.Status()
	if status < 200 || status > 599 {
		return fmt.Errorf("非法响应状态码 %d", status)
	}
	body := w.body.Bytes()
	if w.assetName != "" {
		body = w.assetData
	}
	if len(body) > w.maxBody && w.assetName == "" {
		return fmt.Errorf("响应超过 %d 字节", w.maxBody)
	}
	clean := make(http.Header)
	copyAllowedHeaders(clean, w.headers)
	if w.assetName != "" {
		clean.Set("Content-Type", w.assetType)
		clean.Set("Content-Length", fmt.Sprintf("%d", len(w.assetData)))
		if w.downloadName != "" {
			clean.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", w.downloadName))
		}
	} else {
		if clean.Get("Content-Type") == "" {
			clean.Set("Content-Type", "text/html; charset=utf-8")
		}
		clean.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	}
	if location := clean.Get("Location"); location != "" && !ValidSitePath(location) {
		return errors.New("Location 必须是同站绝对路径")
	}
	// A decoy response is always personalized and must never enter a shared cache.
	clean.Set("Cache-Control", "private, no-store")
	clean.Set("X-Robots-Tag", "noindex, nofollow")
	clean.Set("Referrer-Policy", "no-referrer")
	clean.Del("ETag")
	clean.Del("Last-Modified")
	for key, values := range clean {
		dst.Header()[key] = append([]string(nil), values...)
	}
	dst.WriteHeader(status)
	if request != nil && strings.EqualFold(request.Method, http.MethodHead) {
		return nil
	}
	if len(body) == 0 {
		return nil
	}
	for offset := 0; offset < len(body); offset += 32 << 10 {
		end := offset + 32<<10
		if end > len(body) {
			end = len(body)
		}
		if _, err := dst.Write(body[offset:end]); err != nil {
			return err
		}
	}
	return nil
}

func copyAllowedHeaders(dst, src http.Header) {
	for key, values := range src {
		canonical := http.CanonicalHeaderKey(key)
		if !allowedResponseHeader(canonical) {
			continue
		}
		dst[canonical] = append([]string(nil), values...)
	}
}

func allowedResponseHeader(name string) bool {
	switch name {
	case "Content-Type", "Content-Disposition", "Location", "Set-Cookie", "Server":
		return true
	}
	if strings.HasPrefix(name, "X-Firebreak-") || strings.HasPrefix(name, "X-Forwarded-") {
		return false
	}
	return strings.HasPrefix(name, "X-")
}
