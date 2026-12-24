package honeypot

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type TokenPayload struct {
	Version   string
	EdgeID    string
	RuleID    string
	SessionID string
	IPHash    string
	IssuedAt  int64
	ExpiresAt int64
	Commit    string
	Base      string
}

// Signer creates short tokens that look like leaked development artifacts,
// for example dev.stage-commit-4f2a9c1b-7e3d. The first hash is a per-process
// random base, so it changes on every Edge start; the second is an HMAC excerpt
// bound to the base, session and issuing IP. The token is not self-describing:
// Store keeps the token -> payload mapping and performs the lookup.
type Signer struct {
	key    []byte
	commit string
	base   string
}

func NewSigner(key []byte) (*Signer, error) {
	return NewSignerWithCommit(key, "unknown")
}

func NewSignerWithCommit(key []byte, commit string) (*Signer, error) {
	if len(key) < 16 {
		return nil, errors.New("token key 至少需要 16 字节")
	}
	commit = strings.TrimSpace(commit)
	if commit == "" {
		commit = "unknown"
	}
	baseBytes := make([]byte, 8)
	if _, err := rand.Read(baseBytes); err != nil {
		return nil, err
	}
	return &Signer{
		key: append([]byte(nil), key...), commit: commit,
		base: hex.EncodeToString(baseBytes),
	}, nil
}

// Base returns the per-process hash base truncated to the requested length.
func (s *Signer) Base(length int) string {
	if length < 6 || length > 8 {
		length = DefaultTokenLength
	}
	return s.base[:length]
}

func LoadOrCreateSigner(path string) (*Signer, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return NewSigner(data)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0600); err != nil {
		return nil, err
	}
	return NewSigner(key)
}

func (s *Signer) Commit() string { return s.commit }

func (s *Signer) ipHash(ip string) string {
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte("ip:" + ip))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// ShortToken returns a token like dev.stage-commit-4f2a9c1b-7e3d and its
// payload. The Store must check for collisions and retry if necessary.
func (s *Signer) ShortToken(edgeID, ruleID, sessionID, ip, prefix string, length, suffixLength int, ttl time.Duration) (string, TokenPayload, error) {
	if edgeID == "" || ruleID == "" || sessionID == "" {
		return "", TokenPayload{}, errors.New("token 缺少 edge/rule/session")
	}
	if net.ParseIP(ip) == nil {
		return "", TokenPayload{}, fmt.Errorf("非法来源 IP：%q", ip)
	}
	if prefix == "" {
		prefix = DefaultTokenPrefix
	}
	if length < 6 || length > 8 {
		length = DefaultTokenLength
	}
	if suffixLength < 2 || suffixLength > 4 {
		suffixLength = DefaultTokenSuffixLength
	}
	if ttl <= 0 {
		ttl = DefaultTokenTTLSeconds * time.Second
	}
	base := s.Base(length)
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return "", TokenPayload{}, err
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte(s.commit + "|" + s.base + "|" + edgeID + "|" + ruleID + "|" + sessionID + "|" + ip))
	_, _ = mac.Write(nonce)
	digest := hex.EncodeToString(mac.Sum(nil))
	token := prefix + base + "-" + digest[:suffixLength]
	now := time.Now().UTC()
	payload := TokenPayload{
		Version: "dev", EdgeID: edgeID, RuleID: ruleID, SessionID: sessionID,
		IPHash: s.ipHash(ip), IssuedAt: now.Unix(), ExpiresAt: now.Add(ttl).Unix(),
		Commit: s.commit, Base: base,
	}
	return token, payload, nil
}

func (s *Signer) IPMatches(payload TokenPayload, ip string) bool {
	if net.ParseIP(ip) == nil {
		return false
	}
	return hmac.Equal([]byte(payload.IPHash), []byte(s.ipHash(ip)))
}

func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:12]
}

func ClientIP(request *http.Request) string {
	if request == nil {
		return ""
	}
	if value := strings.TrimSpace(request.Header.Get("X-Firebreak-Real-IP")); net.ParseIP(value) != nil {
		return value
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(request.RemoteAddr))
	if err == nil && net.ParseIP(host) != nil {
		return host
	}
	if net.ParseIP(strings.TrimSpace(request.RemoteAddr)) != nil {
		return strings.TrimSpace(request.RemoteAddr)
	}
	return "127.0.0.1"
}
