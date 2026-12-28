package community

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

type xdrExecutor struct {
	xdrRemote
	id               string
	key              ed25519.PublicKey
	direct           bool
	wake             chan struct{}
	signatureErrors  atomic.Uint64
	claims, receipts xdrHealth
}

func actionsEnabled() bool { return os.Getenv("FIREBREAK_OPENXDR_ACTIONS") == "1" }

func (s *server) openExecutor(export *xdrExport) error {
	if !actionsEnabled() {
		return nil
	}
	remote, err := newRemote("FIREBREAK_OPENXDR_ACTIONS_TOKEN")
	if err != nil {
		return err
	}
	if export != nil && remote.token == export.token {
		return errors.New("OpenXDR actions require a separate token")
	}
	id := strings.TrimSpace(os.Getenv("FIREBREAK_OPENXDR_EXECUTOR_ID"))
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("FIREBREAK_OPENXDR_ACTION_KEY")))
	if !validXDRID(id) || err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("invalid OpenXDR executor ID or action key")
	}
	_, err = s.db.Exec(`CREATE TABLE IF NOT EXISTS xdr_actions(
 id TEXT NOT NULL, executor TEXT NOT NULL, group_id TEXT NOT NULL, site TEXT NOT NULL,
 receipt BLOB NOT NULL, pending INTEGER NOT NULL, created INTEGER NOT NULL, rule_id TEXT,
 PRIMARY KEY(executor,id));
 CREATE INDEX IF NOT EXISTS xdr_pending ON xdr_actions(executor,pending)`)
	if err != nil {
		return err
	}
	s.executor = &xdrExecutor{xdrRemote: remote, id: id, key: key, wake: make(chan struct{}, 1),
		direct: !s.LocalProxy && os.Getenv("FIREBREAK_OPENXDR_DIRECT_CLIENTS") == "1"}
	return nil
}

func (s *server) pruneActions(now time.Time) error {
	_, err := s.db.Exec("DELETE FROM xdr_actions WHERE pending IN (0,-1) AND created<?", now.Add(-expiredRetention).Unix())
	return err
}

type xdrEnvelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type xdrAction struct {
	V         int    `json:"v"`
	ID        string `json:"id"`
	Executor  string `json:"executor"`
	Group     string `json:"group"`
	Action    string `json:"action"`
	Address   string `json:"address"`
	Reason    string `json:"reason"`
	Blocks    string `json:"blocks,omitempty"`
	IssuedAt  string `json:"issuedAt"`
	ClaimBy   string `json:"claimBy"`
	ExpiresAt string `json:"expiresAt,omitempty"`
}

type xdrReceipt struct {
	Outcome   string `json:"outcome"`
	Code      string `json:"code"`
	Detail    string `json:"detail"`
	ExpiresAt string `json:"expiresAt,omitempty"`
}

func validXDRID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func (x *xdrExecutor) verify(e xdrEnvelope) (xdrAction, string) {
	raw, err := base64.StdEncoding.DecodeString(e.Payload)
	sig, sigErr := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil || sigErr != nil || !ed25519.Verify(x.key, append([]byte("openxdr-action-v1\x00"), raw...), sig) {
		x.signatureErrors.Add(1)
		return xdrAction{}, "signature"
	}
	var a xdrAction
	if json.Unmarshal(raw, &a) != nil || !validXDRID(a.ID) {
		return xdrAction{}, "payload"
	}
	return a, ""
}

// IsGlobalUnicast also includes shared, documentation and reserved space.
var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func publicXDRAddress(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.String() != raw || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !globalIPv6.Contains(ip) {
		return false
	}
	for _, p := range specialNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func xdrSuccess(code string, expires int64) xdrReceipt {
	r := xdrReceipt{Outcome: "succeeded", Code: code}
	if expires != 0 {
		r.ExpiresAt = time.Unix(expires, 0).UTC().Format(time.RFC3339)
	}
	return r
}

func xdrFailure(code, detail string) xdrReceipt {
	return xdrReceipt{Outcome: "failed", Code: code, Detail: detail}
}

const xdrClockTolerance = 30 * time.Second

func (s *server) decideAction(site string, a xdrAction, skew bool, now time.Time) (xdrReceipt, *accessEntry) {
	if a.Executor != s.executor.id {
		return xdrFailure("wrong_executor", ""), nil
	}
	if a.V != 1 || a.Action != "block_address" && a.Action != "unblock_address" {
		return xdrReceipt{Outcome: "unsupported", Code: "unsupported"}, nil
	}
	if !validXDRID(a.Group) || !publicXDRAddress(a.Address) || utf8.RuneCountInString(a.Reason) > 120 {
		return xdrFailure("internal", "Invalid action fields"), nil
	}
	// A release can only remove the original rule. It remains safe during
	// clock drift and after the operator detaches or switches sites.
	if a.Action == "unblock_address" {
		if !validXDRID(a.Blocks) || a.ExpiresAt != "" {
			return xdrFailure("internal", "Invalid unblock fields"), nil
		}
		return xdrSuccess("removed", 0), nil
	}
	issued, e1 := time.Parse(time.RFC3339, a.IssuedAt)
	claim, e2 := time.Parse(time.RFC3339, a.ClaimBy)
	if skew || e1 != nil || e2 != nil || issued.After(now.Add(xdrClockTolerance)) || !claim.After(issued) || claim.Sub(issued) > 5*time.Minute || !claim.After(now) {
		return xdrFailure("expired", "Check the claim window and system clock"), nil
	}
	state := s.access.state.Load()
	if site == "" || state == nil || state.site != site {
		return xdrFailure("no_site", ""), nil
	}
	if !s.executor.direct {
		return xdrFailure("proxy_not_confirmed", ""), nil
	}
	end, err := time.Parse(time.RFC3339, a.ExpiresAt)
	if err != nil || a.Blocks != "" || end.Unix() <= now.Unix() || !end.After(issued) || end.Sub(issued) > 24*time.Hour || end.Sub(now) > 24*time.Hour+xdrClockTolerance {
		return xdrFailure("expired", "Invalid block lifetime"), nil
	}
	if e, ok := s.access.match(site, a.Address); ok {
		if e.rule.Kind == "allow" {
			return xdrFailure("allowlisted", ""), nil
		}
		return xdrSuccess("already_blocked", e.rule.Expires), nil
	}
	active := 0
	for _, e := range state.byPrefix {
		if e.rule.Expires == 0 || e.rule.Expires > now.Unix() {
			active++
		}
	}
	if active >= maxActiveRules {
		return xdrFailure("capacity", ""), nil
	}
	rule := accessRule{ID: secret()[:24], Kind: "deny", Address: a.Address, Reason: a.Reason,
		Source: "openxdr", Actor: "OpenXDR", Created: now.Unix(), Expires: end.Unix()}
	prefix, _ := accessPrefix(a.Address) // Already validated as a single canonical IP.
	return xdrSuccess("applied", rule.Expires), &accessEntry{rule, prefix, new(atomic.Uint64)}
}

// Keep the site stable through commit, never across a network call. The rule
// and exact receipt become durable together, before publishing the new view.
func (s *server) executeAction(ctx context.Context, claimedSite string, a xdrAction, skew bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	site := ""
	if a.Action == "block_address" {
		if current, _ := s.policySite(ctx); current == claimedSite {
			site = current
		}
	}
	s.access.write.Lock()
	defer s.access.write.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec("UPDATE xdr_actions SET pending=1 WHERE id=? AND executor=?", a.ID, s.executor.id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return tx.Commit()
	}
	now := time.Now()
	r, added := s.decideAction(site, a, skew, now)
	var ruleID sql.NullString
	var remove string
	if added != nil {
		if err = insertAccess(tx, site, added.rule); err != nil {
			return err
		}
		ruleID = sql.NullString{String: added.rule.ID, Valid: true}
	} else if r.Code == "removed" {
		err = tx.QueryRow(`DELETE FROM ip_access WHERE (id,site)=(
 SELECT rule_id,site FROM xdr_actions WHERE executor=? AND id=? AND group_id=?)
 AND address=? AND kind='deny' AND source='openxdr' RETURNING id,site`,
			a.Executor, a.Blocks, a.Group, a.Address).Scan(&remove, &site)
		if errors.Is(err, sql.ErrNoRows) {
			r = xdrSuccess("already_absent", 0)
		} else if err != nil {
			return err
		}
	}
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO xdr_actions VALUES(?,?,?,?,?,1,?,?)", a.ID, s.executor.id, a.Group, site, body, now.Unix(), ruleID); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if state := s.access.state.Load(); state != nil && state.site == site && (added != nil || remove != "") {
		s.access.publish(state, remove, added)
	}
	return nil
}
