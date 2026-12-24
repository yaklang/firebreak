package honeypot

import (
	"container/list"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
)

type IPStat struct {
	IP        string    `json:"ip"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Requests  uint64    `json:"requests"`
	Issued    bool      `json:"issued"`
	TokenHash string    `json:"tokenHash,omitempty"`
	Token     string    `json:"-"`
}

const (
	maxObservedIPs = 100
	sweepInterval  = 5 * time.Second

	lruTierIssued uint8 = 1
	lruTierActive uint8 = 2
)

type Session struct {
	ID             string            `json:"id"`
	GroupID        string            `json:"groupId"`
	RuleID         string            `json:"ruleId"`
	Site           string            `json:"site"`
	PrimaryIP      string            `json:"primaryIp"`
	ObservedIPs    []IPStat          `json:"observedIps"`
	CrossIP        bool              `json:"crossIp"`
	Resumed        bool              `json:"resumed"`
	MergeLimit     int               `json:"mergeLimit"`
	MergeOverflow  bool              `json:"mergeOverflow"`
	MergedSessions int               `json:"mergedSessions"`
	State          string            `json:"state"`
	UA             string            `json:"ua"`
	Commit         string            `json:"commit,omitempty"`
	TokenBase      string            `json:"tokenBase,omitempty"`
	Step           map[string]string `json:"step,omitempty"`
	FirstSeen      time.Time         `json:"firstSeen"`
	LastSeen       time.Time         `json:"lastSeen"`
	Requests       uint64            `json:"requests"`
	Captures       uint64            `json:"captures"`
	ExpiresAt      time.Time         `json:"expiresAt"`

	ipKey   string
	tokens  []string
	lruElem *list.Element
	lruTier uint8
}

type SessionInfo struct {
	SessionID     string    `json:"sessionId"`
	GroupID       string    `json:"groupId"`
	PrimaryIP     string    `json:"primaryIp"`
	ObservedIPs   []string  `json:"observedIps"`
	CrossIP       bool      `json:"crossIp"`
	MergeOverflow bool      `json:"mergeOverflow"`
	FirstSeen     time.Time `json:"firstSeen"`
	LastSeen      time.Time `json:"lastSeen"`
	Requests      uint64    `json:"requests"`
	Captures      uint64    `json:"captures"`
	Commit        string    `json:"commit,omitempty"`
	TokenBase     string    `json:"tokenBase,omitempty"`
}

type Store struct {
	mu        sync.Mutex
	sessions  map[string]*Session
	byIPKey   map[string]string
	byIP      map[string]map[string]struct{}
	byToken   map[string]TokenPayload
	issuedLRU *list.List
	activeLRU *list.List
	lastSweep time.Time
	max       int
	now       func() time.Time
	onEvict   func(tokens []string)
}

// SetEvictHook registers a callback invoked asynchronously with expired or
// evicted honeypot tokens so host-managed VPN peers can be revoked automatically.
func (s *Store) SetEvictHook(fn func(tokens []string)) {
	s.mu.Lock()
	s.onEvict = fn
	s.mu.Unlock()
}

// GroupTokens returns all currently active short tokens belonging to groupID.
func (s *Store) GroupTokens(groupID string) []string {
	if s == nil || groupID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, sess := range s.sessions {
		if sess != nil && sess.GroupID == groupID {
			out = append(out, sess.tokens...)
		}
	}
	return out
}

type StoreStats struct {
	Sessions      int    `json:"sessions"`
	Tokens        int    `json:"tokens"`
	CrossIP       int    `json:"crossIpSessions"`
	MergeOverflow int    `json:"mergeOverflowSessions"`
	ObservedIPs   int    `json:"observedIps"`
	Captures      uint64 `json:"captures"`
}

func (s *Store) Stats() StoreStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := StoreStats{Sessions: len(s.sessions), Tokens: len(s.byToken)}
	for _, session := range s.sessions {
		mergeStats(&stats, session)
	}
	return stats
}

// RuleStats reports bounded per-rule session health for Edge status.
func (s *Store) RuleStats(ruleID string) StoreStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	var stats StoreStats
	for _, session := range s.sessions {
		if session.RuleID != ruleID {
			continue
		}
		stats.Sessions++
		mergeStats(&stats, session)
	}
	for _, payload := range s.byToken {
		if payload.RuleID == ruleID {
			stats.Tokens++
		}
	}
	return stats
}

func mergeStats(stats *StoreStats, session *Session) {
	if session.CrossIP {
		stats.CrossIP++
	}
	if session.MergeOverflow {
		stats.MergeOverflow++
	}
	stats.ObservedIPs += len(session.ObservedIPs)
	stats.Captures += session.Captures
}

func NewStore(maxSessions int) *Store {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	return &Store{
		sessions:  map[string]*Session{},
		byIPKey:   map[string]string{},
		byIP:      map[string]map[string]struct{}{},
		byToken:   map[string]TokenPayload{},
		issuedLRU: list.New(),
		activeLRU: list.New(),
		max:       maxSessions,
		now:       func() time.Time { return time.Now().UTC() },
	}
}

// Issue returns a token for the given IP. A live IP key reuses its session;
// a new IP gets a new session and token.
func (s *Store) Issue(ruleID, site, ip, ua, edgeID string, signer *Signer, policy TokenPolicy) (string, TokenPayload, *Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= sweepInterval || now.Before(s.lastSweep) {
		s.sweepLocked(now)
	}
	ttl := time.Duration(policy.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = DefaultTokenTTLSeconds * time.Second
	}
	mergeLimit := policy.MergeLimit
	if mergeLimit <= 0 {
		mergeLimit = DefaultMergeLimit
	}
	ipKey := ruleID + "|" + site + "|" + ip
	var session *Session
	if id := s.byIPKey[ipKey]; id != "" {
		if current := s.sessions[id]; current != nil {
			if now.Before(current.ExpiresAt) {
				session = current
			} else {
				s.deleteSessionLocked(current)
			}
		} else {
			delete(s.byIPKey, ipKey)
		}
	}
	if session == nil {
		id := uuid.NewString()
		session = &Session{
			ID:          id,
			GroupID:     id,
			RuleID:      ruleID,
			Site:        site,
			PrimaryIP:   ip,
			ObservedIPs: []IPStat{{IP: ip, FirstSeen: now, LastSeen: now, Issued: true}},
			MergeLimit:  mergeLimit,
			State:       "issued",
			UA:          ua,
			Commit:      signer.Commit(),
			Step:        map[string]string{},
			FirstSeen:   now,
			LastSeen:    now,
			ExpiresAt:   now.Add(ttl),
			ipKey:       ipKey,
		}
		s.sessions[id] = session
		s.byIPKey[ipKey] = id
		s.indexSessionLocked(session)
		s.touchLRULocked(session)
		s.evictLocked(now)
	}
	for i := range session.ObservedIPs {
		if session.ObservedIPs[i].IP != ip || session.ObservedIPs[i].Token == "" {
			continue
		}
		payload, ok := s.byToken[session.ObservedIPs[i].Token]
		if !ok || payload.SessionID != session.ID || payload.ExpiresAt-now.Unix() <= 60 {
			continue
		}
		session.UA = ua
		session.TokenBase = payload.Base
		session.LastSeen = now
		session.ObservedIPs[i].Issued = true
		session.ObservedIPs[i].LastSeen = now
		if session.ExpiresAt.Before(now.Add(ttl)) {
			session.ExpiresAt = now.Add(ttl)
		}
		s.touchLRULocked(session)
		return session.ObservedIPs[i].Token, payload, cloneSession(session), nil
	}
	var token string
	var payload TokenPayload
	for attempt := 0; attempt < 16; attempt++ {
		candidate, candidatePayload, err := signer.ShortToken(edgeID, ruleID, session.ID, ip, policy.Prefix, policy.Length, policy.SuffixLength, ttl)
		if err != nil {
			return "", TokenPayload{}, nil, err
		}
		if _, exists := s.byToken[candidate]; exists {
			continue
		}
		token, payload = candidate, candidatePayload
		break
	}
	if token == "" {
		return "", TokenPayload{}, nil, errors.New("无法生成唯一蜜罐 token")
	}
	s.byToken[token] = payload
	session.tokens = append(session.tokens, token)
	session.Commit = signer.Commit()
	session.TokenBase = payload.Base
	hash := TokenHash(token)
	session.UA = ua
	session.LastSeen = now
	if !session.ExpiresAt.After(now) || session.ExpiresAt.Before(now.Add(ttl)) {
		session.ExpiresAt = now.Add(ttl)
	}
	for i := range session.ObservedIPs {
		if session.ObservedIPs[i].IP == ip {
			session.ObservedIPs[i].Issued = true
			session.ObservedIPs[i].TokenHash = hash
			session.ObservedIPs[i].Token = token
			session.ObservedIPs[i].LastSeen = now
			break
		}
	}
	s.touchLRULocked(session)
	return token, payload, cloneSession(session), nil
}

// GetOrResume returns the token's session, adds the current IP, and merges
// related sessions. ipMatches reports whether the token was issued to ip.
func (s *Store) GetOrResume(payload TokenPayload, ip, ua string, ipMatches bool, mergeLimit int) (*Session, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	session := s.sessions[payload.SessionID]
	if session == nil {
		session = &Session{
			ID:          payload.SessionID,
			GroupID:     payload.SessionID,
			RuleID:      payload.RuleID,
			PrimaryIP:   "",
			ObservedIPs: []IPStat{{IP: ip, FirstSeen: now, LastSeen: now}},
			Resumed:     true,
			MergeLimit:  mergeLimit,
			State:       "active",
			UA:          ua,
			Commit:      payload.Commit,
			TokenBase:   payload.Base,
			Step:        map[string]string{},
			FirstSeen:   now,
			LastSeen:    now,
			ExpiresAt:   time.Unix(payload.ExpiresAt, 0).UTC(),
		}
		s.sessions[session.ID] = session
		s.indexSessionLocked(session)
		s.touchLRULocked(session)
		s.evictLocked(now)
	}
	session.State = "active"
	session.LastSeen = now
	session.Requests++
	if session.MergeLimit <= 0 {
		session.MergeLimit = mergeLimit
	}
	if !ipMatches {
		session.CrossIP = true
	}
	s.touchIPLocked(session, ip, now, false)
	s.touchLRULocked(session)
	s.mergeRelatedLocked(session, mergeLimit)
	return cloneSession(session), session.CrossIP, session.MergeOverflow
}

func (s *Store) touchIPLocked(session *Session, ip string, now time.Time, issued bool) {
	for i := range session.ObservedIPs {
		if session.ObservedIPs[i].IP == ip {
			session.ObservedIPs[i].LastSeen = now
			session.ObservedIPs[i].Requests++
			if issued {
				session.ObservedIPs[i].Issued = true
			}
			return
		}
	}
	if len(session.ObservedIPs) >= maxObservedIPs {
		return
	}
	session.ObservedIPs = append(session.ObservedIPs, IPStat{IP: ip, FirstSeen: now, LastSeen: now, Requests: 1, Issued: issued})
	s.indexIPLocked(ip, session.ID)
}

// mergeRelatedLocked merges sessions sharing any observed IP. The limit is a
// cap on the group size, never a rejection condition.
func (s *Store) mergeRelatedLocked(session *Session, limit int) {
	if limit <= 0 {
		limit = DefaultMergeLimit
	}
	session.MergeLimit = limit
	if session.GroupID == "" {
		session.GroupID = session.ID
	}
	relatedSet := map[string]*Session{}
	for _, stat := range session.ObservedIPs {
		for id := range s.byIP[stat.IP] {
			if id == session.ID {
				continue
			}
			if other := s.sessions[id]; other != nil {
				relatedSet[id] = other
			}
		}
	}
	related := make([]*Session, 0, len(relatedSet))
	for _, other := range relatedSet {
		related = append(related, other)
	}
	sort.Slice(related, func(i, j int) bool { return related[i].FirstSeen.Before(related[j].FirstSeen) })
	if len(related) == 0 {
		session.MergedSessions = s.groupSizeLocked(session.GroupID)
		return
	}
	// Adopt the oldest existing group if the current session is still its own anchor.
	groupID := session.GroupID
	if groupID == session.ID {
		for _, other := range related {
			if other.GroupID != "" && other.GroupID != other.ID {
				groupID = other.GroupID
				break
			}
		}
	}
	session.GroupID = groupID
	count := s.groupSizeLocked(groupID)
	for _, other := range related {
		if other.GroupID == groupID {
			continue
		}
		if other.GroupID != "" && other.GroupID != other.ID && other.GroupID != groupID {
			// Different established groups sharing an IP: keep them separate but
			// mark overflow so the operator can see the correlation.
			session.MergeOverflow = true
			continue
		}
		if count >= limit {
			session.MergeOverflow = true
			other.MergeOverflow = true
			continue
		}
		other.GroupID = groupID
		count++
	}
	session.MergedSessions = s.groupSizeLocked(groupID)
}

func (s *Store) indexSessionLocked(session *Session) {
	for _, stat := range session.ObservedIPs {
		s.indexIPLocked(stat.IP, session.ID)
	}
}

func (s *Store) indexIPLocked(ip, id string) {
	if ip == "" {
		return
	}
	set := s.byIP[ip]
	if set == nil {
		set = map[string]struct{}{}
		s.byIP[ip] = set
	}
	set[id] = struct{}{}
}

func (s *Store) unindexSessionLocked(session *Session) {
	for _, stat := range session.ObservedIPs {
		set := s.byIP[stat.IP]
		if set == nil {
			continue
		}
		delete(set, session.ID)
		if len(set) == 0 {
			delete(s.byIP, stat.IP)
		}
	}
}

func (s *Store) groupSizeLocked(groupID string) int {
	count := 0
	for _, session := range s.sessions {
		if session.GroupID == groupID {
			count++
		}
	}
	return count
}

func (s *Store) SetStep(sessionID, key, value string) {
	if key == "" || len(key) > 64 || len(value) > 1024 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if session := s.sessions[sessionID]; session != nil {
		if session.Step == nil {
			session.Step = map[string]string{}
		}
		if len(session.Step) >= 16 {
			if _, exists := session.Step[key]; !exists {
				return
			}
		}
		session.Step[key] = value
	}
}

func (s *Store) IncCapture(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session := s.sessions[sessionID]; session != nil {
		session.Captures++
	}
}

func (s *Store) RelatedSessions(sessionID string, limit int) []SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	session := s.sessions[sessionID]
	if session == nil {
		return nil
	}
	if limit <= 0 || limit > session.MergeLimit {
		limit = session.MergeLimit
	}
	seen := map[string]bool{session.ID: true}
	var related []*Session
	for _, other := range s.sessions {
		if seen[other.ID] || other.GroupID != session.GroupID {
			continue
		}
		seen[other.ID] = true
		related = append(related, other)
	}
	// Overflow groups stay separate by design, but sessions sharing an observed
	// IP are still useful correlation evidence for ctx.RelatedSessions.
	for _, stat := range session.ObservedIPs {
		for id := range s.byIP[stat.IP] {
			if seen[id] {
				continue
			}
			if other := s.sessions[id]; other != nil {
				seen[id] = true
				related = append(related, other)
			}
		}
	}
	sort.Slice(related, func(i, j int) bool { return related[i].FirstSeen.Before(related[j].FirstSeen) })
	out := make([]SessionInfo, 0, limit)
	for _, other := range related {
		if len(out) >= limit {
			break
		}
		out = append(out, sessionInfo(other))
	}
	return out
}

func (s *Store) QuerySession(sessionID string) *SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session := s.sessions[sessionID]; session != nil {
		info := sessionInfo(session)
		return &info
	}
	return nil
}

func sessionInfo(session *Session) SessionInfo {
	ips := make([]string, 0, len(session.ObservedIPs))
	for _, stat := range session.ObservedIPs {
		ips = append(ips, stat.IP)
	}
	return SessionInfo{
		SessionID: session.ID, GroupID: session.GroupID, PrimaryIP: session.PrimaryIP,
		ObservedIPs: ips, CrossIP: session.CrossIP, MergeOverflow: session.MergeOverflow,
		FirstSeen: session.FirstSeen, LastSeen: session.LastSeen,
		Requests: session.Requests, Captures: session.Captures, Commit: session.Commit,
		TokenBase: session.TokenBase,
	}
}

// LookupToken resolves a short token. The token is not self-describing; the
// Store is the authority for its session, IP binding and expiry.
func (s *Store) LookupToken(token string) (TokenPayload, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	payload, ok := s.byToken[token]
	if !ok {
		return TokenPayload{}, false
	}
	if s.now().Unix() > payload.ExpiresAt {
		delete(s.byToken, token)
		return TokenPayload{}, false
	}
	if _, ok := s.sessions[payload.SessionID]; !ok {
		delete(s.byToken, token)
		return TokenPayload{}, false
	}
	return payload, true
}

func (s *Store) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.now())
}

func (s *Store) touchLRULocked(session *Session) {
	targetTier := lruTierIssued
	targetList := s.issuedLRU
	if session.State == "active" {
		targetTier = lruTierActive
		targetList = s.activeLRU
	}
	if session.lruElem != nil {
		if session.lruTier == targetTier {
			targetList.MoveToFront(session.lruElem)
			return
		}
		if session.lruTier == lruTierIssued {
			s.issuedLRU.Remove(session.lruElem)
		} else {
			s.activeLRU.Remove(session.lruElem)
		}
	}
	session.lruElem = targetList.PushFront(session)
	session.lruTier = targetTier
}

func (s *Store) deleteSessionLocked(session *Session) {
	if session == nil {
		return
	}
	if session.lruElem != nil {
		if session.lruTier == lruTierIssued {
			s.issuedLRU.Remove(session.lruElem)
		} else if session.lruTier == lruTierActive {
			s.activeLRU.Remove(session.lruElem)
		}
		session.lruElem = nil
		session.lruTier = 0
	}
	s.unindexSessionLocked(session)
	delete(s.sessions, session.ID)
	if session.ipKey != "" && s.byIPKey[session.ipKey] == session.ID {
		delete(s.byIPKey, session.ipKey)
	}
	var evicted []string
	for _, token := range session.tokens {
		if payload, ok := s.byToken[token]; ok && payload.SessionID == session.ID {
			delete(s.byToken, token)
			evicted = append(evicted, token)
		}
	}
	session.tokens = nil
	if len(evicted) > 0 && s.onEvict != nil {
		hook := s.onEvict
		go hook(evicted)
	}
}

func (s *Store) sweepLocked(now time.Time) {
	s.lastSweep = now
	for _, session := range s.sessions {
		if now.After(session.ExpiresAt) {
			s.deleteSessionLocked(session)
		}
	}
	for token, payload := range s.byToken {
		if now.Unix() > payload.ExpiresAt {
			delete(s.byToken, token)
			continue
		}
		if _, ok := s.sessions[payload.SessionID]; !ok {
			delete(s.byToken, token)
		}
	}
}

func (s *Store) evictLocked(now time.Time) {
	if len(s.sessions) <= s.max {
		return
	}
	// Sweep expired entries before evicting live sessions when full.
	if now.Sub(s.lastSweep) >= time.Second {
		s.sweepLocked(now)
	}
	// Always evict oldest untriggered (issued) visitor sessions before active
	// attacker sessions so normal traffic floods cannot displace active decoys.
	for len(s.sessions) > s.max {
		var victim *Session
		if elem := s.issuedLRU.Back(); elem != nil {
			victim = elem.Value.(*Session)
		} else if elem := s.activeLRU.Back(); elem != nil {
			victim = elem.Value.(*Session)
		} else {
			break
		}
		s.deleteSessionLocked(victim)
	}
}

func cloneSession(session *Session) *Session {
	if session == nil {
		return nil
	}
	clone := *session
	clone.lruElem = nil
	clone.tokens = nil
	clone.ObservedIPs = append([]IPStat(nil), session.ObservedIPs...)
	clone.Step = map[string]string{}
	for key, value := range session.Step {
		clone.Step[key] = value
	}
	return &clone
}
