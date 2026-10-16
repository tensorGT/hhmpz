package antibot

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/keywatch/keywatch-api/internal/audit"
	"github.com/keywatch/keywatch-api/internal/netsec"
)

var scannerAgents = []string{
	"sqlmap", "nikto", "nuclei", "ffuf", "gobuster", "dirbuster", "wfuzz",
	"masscan", "nmap", "zgrab", "httpx", "subfinder", "acunetix", "nessus",
	"openvas", "burpsuite", "zaproxy", "paros", "jaeles", "feroxbuster",
	"gptbot", "chatgpt-user", "oai-searchbot", "claudebot", "anthropic-ai",
	"bytespider", "ccbot", "perplexitybot", "headlesschrome", "phantomjs",
	"selenium", "playwright",
}

var honeypotPrefixes = []string{
	"/.env", "/.git", "/wp-login", "/wp-admin", "/wp-content", "/phpmyadmin",
	"/actuator", "/api/v1/debug", "/admin.php", "/server-status", "/config.json",
	"/swagger.json", "/v2/api-docs", "/cgi-bin", "/.aws", "/.ssh",
}

var injectionSignatures = []string{
	"../", "..\\", "%2e%2e", "<script", "union select", "union+select",
	"${jndi:", "/etc/passwd", "cmd.exe", "powershell", "eval(", "base64_decode(",
}

type ActivityLog struct {
	ID          string    `json:"id"`
	IPAddress   string    `json:"ip_address"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	UserAgent   string    `json:"user_agent"`
	StatusCode  int       `json:"status_code"`
	ThreatScore int       `json:"threat_score"`
	IsBlocked   bool      `json:"is_blocked"`
	Reason      string    `json:"reason"`
	IncidentID  *string   `json:"incident_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type BlockedIP struct {
	IPAddress    string    `json:"ip_address"`
	Reason       string    `json:"reason"`
	IncidentID   string    `json:"incident_id"`
	ThreatScore  int       `json:"threat_score"`
	BlockedUntil time.Time `json:"blocked_until"`
	CreatedAt    time.Time `json:"created_at"`
}

type banRecord struct {
	Reason       string    `json:"reason"`
	IncidentID   string    `json:"incident_id"`
	ThreatScore  int       `json:"threat_score"`
	BlockedUntil time.Time `json:"blocked_until"`
}

type logEvent struct {
	ip          string
	method      string
	path        string
	userAgent   string
	statusCode  int
	threatScore int
	isBlocked   bool
	reason      string
	incidentID  string
	requestID   string
}

type banPersistEvent struct {
	ip          string
	reason      string
	incidentID  string
	score       int
	blockedUntil time.Time
}

// RedisStore abstracts Redis operations for IP ban storage (supports go-redis and Upstash REST).
type RedisStore interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Set(ctx context.Context, key, val string, ttl time.Duration) error
	Del(ctx context.Context, keys ...string) error
}

// Guard provides antibot detection, honeypot traps,
// and asynchronous IP activity logging.
type Guard struct {
	db             *pgxpool.Pool
	rdb            RedisStore
	logger         *slog.Logger
	tarpitDelay    time.Duration
	trustedProxies []netip.Prefix
	logCh          chan logEvent
	banCh          chan banPersistEvent

	mu      sync.RWMutex
	bans    map[string]banRecord
	strikes map[string]int
}

func NewGuard(db *pgxpool.Pool, rdb RedisStore, logger *slog.Logger, tarpitDelay time.Duration) *Guard {
	return &Guard{
		db:          db,
		rdb:         rdb,
		logger:      logger,
		tarpitDelay: tarpitDelay,
		logCh:       make(chan logEvent, 1024),
		banCh:       make(chan banPersistEvent, 256),
		bans:        make(map[string]banRecord),
		strikes:     make(map[string]int),
	}
}

// SetTrustedProxies configures CIDRs/IPs whose X-Forwarded-For headers are trusted.
func (g *Guard) SetTrustedProxies(proxies []netip.Prefix) {
	g.trustedProxies = proxies
}

// StartLogWriter drains IP activity logs and ban persistence events to Postgres until ctx is cancelled.
func (g *Guard) StartLogWriter(ctx context.Context) {
	if g.db == nil {
		<-ctx.Done()
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-g.logCh:
			var incPtr *string
			if ev.incidentID != "" {
				incPtr = &ev.incidentID
			}
			_, _ = g.db.Exec(ctx, `
				INSERT INTO ip_activity_logs (ip_address, method, path, user_agent, status_code, threat_score, is_blocked, reason, incident_id, request_id)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			`, ev.ip, ev.method, ev.path, ev.userAgent, ev.statusCode, ev.threatScore, ev.isBlocked, ev.reason, incPtr, ev.requestID)
		case bev := <-g.banCh:
			_, _ = g.db.Exec(ctx, `
				INSERT INTO blocked_ips (ip_address, reason, incident_id, threat_score, blocked_until)
				VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (ip_address) DO UPDATE
				SET reason = EXCLUDED.reason, incident_id = EXCLUDED.incident_id,
				    threat_score = EXCLUDED.threat_score, blocked_until = EXCLUDED.blocked_until
			`, bev.ip, bev.reason, bev.incidentID, bev.score, bev.blockedUntil)
		}
	}
}

// Middleware inspects incoming requests for hostile bots, AI scrapers, honeypots,
// and injection attempts, logs all IP activity, and returns structured JSON warnings.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := netsec.ExtractClientIP(r, g.trustedProxies)
		ua := r.Header.Get("User-Agent")
		path := r.URL.Path

		// Always allow health checks without interference.
		if path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}

		reqID := audit.RequestMetaFromContext(r.Context()).RequestID

		// 1. Check active ban list first.
		if ban, banned := g.isBanned(ip); banned {
			g.recordLog(ip, r.Method, path, ua, http.StatusForbidden, ban.ThreatScore, true, "ACTIVE_IP_BAN:"+ban.Reason, ban.IncidentID, reqID)
			writeScaryWarning(w, http.StatusForbidden, ip, ban.IncidentID, "ACTIVE_QUARANTINE_ENFORCED", ban.Reason, ban.BlockedUntil)
			return
		}

		// 2. Evaluate request against antibot & scanner rules.
		if score, classification, reason, banDur := g.inspectRequest(r, ua); score >= 80 {
			incID := newIncidentID()
			blockedUntil := time.Now().Add(banDur)
			g.banIP(ip, reason, incID, score, blockedUntil)

			g.logger.Warn("antibot intercepted hostile request",
				"ip", ip,
				"method", r.Method,
				"path", path,
				"ua", ua,
				"classification", classification,
				"incident_id", incID,
				"request_id", reqID,
			)

			g.recordLog(ip, r.Method, path, ua, http.StatusForbidden, score, true, reason, incID, reqID)
			writeScaryWarning(w, http.StatusForbidden, ip, incID, classification, reason, blockedUntil)
			return
		}

		// 3. Wrap response writer to capture status code and log traffic.
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)

		g.recordLog(ip, r.Method, path, ua, rw.status, 0, false, "", "", reqID)
	})
}

func (g *Guard) inspectRequest(r *http.Request, ua string) (score int, classification, reason string, banDur time.Duration) {
	lowerPath := strings.ToLower(r.URL.Path)
	lowerRawQuery := strings.ToLower(r.URL.RawQuery)
	lowerUA := strings.ToLower(strings.TrimSpace(ua))

	// Honeypot decoy routes -> instant 30m ban.
	for _, hp := range honeypotPrefixes {
		if strings.HasPrefix(lowerPath, hp) {
			return 100, "HONEYPOT_TRAP_TRIGGERED", "UNAUTHORIZED_SENSITIVE_PATH_ENUMERATION", 30 * time.Minute
		}
	}

	// Path traversal / SQLi / XSS / JNDI signatures -> instant 30m ban.
	combined := lowerPath + "?" + lowerRawQuery
	for _, sig := range injectionSignatures {
		if strings.Contains(combined, sig) {
			return 100, "EXPLOIT_PAYLOAD_DETECTED", "MALICIOUS_INJECTION_SIGNATURE", 30 * time.Minute
		}
	}

	// Known AI crawlers, fuzzers, and security scanners -> 20m ban.
	for _, bot := range scannerAgents {
		if lowerUA != "" && strings.Contains(lowerUA, bot) {
			return 95, "AI_SCRAPER_OR_SECURITY_SCANNER", "PROHIBITED_AUTOMATED_TOOL:" + strings.ToUpper(bot), 20 * time.Minute
		}
	}

	return 0, "", "", 0
}

func (g *Guard) isBanned(ip string) (banRecord, bool) {
	if g.rdb != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		raw, err := g.rdb.Get(ctx, "ban:"+ip)
		if err == nil {
			var rec banRecord
			if json.Unmarshal(raw, &rec) == nil && time.Now().Before(rec.BlockedUntil) {
				return rec, true
			}
		}
		return banRecord{}, false
	}

	g.mu.RLock()
	rec, ok := g.bans[ip]
	g.mu.RUnlock()
	if !ok {
		return banRecord{}, false
	}
	if time.Now().After(rec.BlockedUntil) {
		g.mu.Lock()
		delete(g.bans, ip)
		g.mu.Unlock()
		return banRecord{}, false
	}
	return rec, true
}

func (g *Guard) banIP(ip, reason, incidentID string, score int, until time.Time) {
	rec := banRecord{
		Reason:       reason,
		IncidentID:   incidentID,
		ThreatScore:  score,
		BlockedUntil: until,
	}

	if g.rdb != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if raw, err := json.Marshal(rec); err == nil {
			_ = g.rdb.Set(ctx, "ban:"+ip, string(raw), time.Until(until))
		}
		cancel()
	} else {
		now := time.Now()
		g.mu.Lock()
		if len(g.bans) > 4096 {
			for k, v := range g.bans {
				if now.After(v.BlockedUntil) {
					delete(g.bans, k)
				}
			}
		}
		g.bans[ip] = rec
		g.mu.Unlock()
	}

	if g.db != nil {
		select {
		case g.banCh <- banPersistEvent{
			ip:           ip,
			reason:       reason,
			incidentID:   incidentID,
			score:        score,
			blockedUntil: until,
		}:
		default:
		}
	}
}

func (g *Guard) recordLog(ip, method, path, ua string, status, score int, blocked bool, reason, incidentID, requestID string) {
	select {
	case g.logCh <- logEvent{
		ip:          ip,
		method:      method,
		path:        path,
		userAgent:   ua,
		statusCode:  status,
		threatScore: score,
		isBlocked:   blocked,
		reason:      reason,
		incidentID:  incidentID,
		requestID:   requestID,
	}:
	default:
	}
}

func (g *Guard) tarpit(ctx context.Context) {
	if g.tarpitDelay <= 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(g.tarpitDelay):
	}
}

type EventFilter struct {
	OnlyBlocked bool
	IP          string
	IncidentID  string
	Path        string
	MinScore    int
	From        *time.Time
	To          *time.Time
}

func (g *Guard) ManualBanIP(ip, reason string, dur time.Duration) string {
	incID := newIncidentID()
	if dur <= 0 {
		dur = 60 * time.Minute
	}
	g.banIP(ip, reason, incID, 100, time.Now().Add(dur))
	return incID
}

func (g *Guard) ListEvents(ctx context.Context, onlyBlocked bool) ([]ActivityLog, error) {
	return g.ListEventsFiltered(ctx, EventFilter{OnlyBlocked: onlyBlocked})
}

func (g *Guard) ListEventsFiltered(ctx context.Context, f EventFilter) ([]ActivityLog, error) {
	query := `
		SELECT id, ip_address, method, path, user_agent, status_code, threat_score, is_blocked, reason, incident_id, created_at
		FROM ip_activity_logs
		WHERE 1=1
	`
	args := []any{}
	if f.OnlyBlocked {
		query += ` AND is_blocked = TRUE`
	}
	if f.IP != "" {
		args = append(args, f.IP)
		query += ` AND ip_address = $` + strconv.Itoa(len(args))
	}
	if f.IncidentID != "" {
		args = append(args, f.IncidentID)
		query += ` AND incident_id = $` + strconv.Itoa(len(args))
	}
	if f.Path != "" {
		args = append(args, "%"+f.Path+"%")
		query += ` AND path ILIKE $` + strconv.Itoa(len(args))
	}
	if f.MinScore > 0 {
		args = append(args, f.MinScore)
		query += ` AND threat_score >= $` + strconv.Itoa(len(args))
	}
	if f.From != nil {
		args = append(args, *f.From)
		query += ` AND created_at >= $` + strconv.Itoa(len(args))
	}
	if f.To != nil {
		args = append(args, *f.To)
		query += ` AND created_at <= $` + strconv.Itoa(len(args))
	}
	query += ` ORDER BY created_at DESC LIMIT 200`

	rows, err := g.db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []ActivityLog{}
	for rows.Next() {
		var a ActivityLog
		if err := rows.Scan(&a.ID, &a.IPAddress, &a.Method, &a.Path, &a.UserAgent, &a.StatusCode, &a.ThreatScore, &a.IsBlocked, &a.Reason, &a.IncidentID, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (g *Guard) ListBlockedIPs(ctx context.Context) ([]BlockedIP, error) {
	rows, err := g.db.Query(ctx, `
		SELECT ip_address, reason, incident_id, threat_score, blocked_until, created_at
		FROM blocked_ips
		WHERE blocked_until > NOW()
		ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []BlockedIP{}
	for rows.Next() {
		var b BlockedIP
		if err := rows.Scan(&b.IPAddress, &b.Reason, &b.IncidentID, &b.ThreatScore, &b.BlockedUntil, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (g *Guard) UnbanIP(ctx context.Context, ip string) error {
	if g.rdb != nil {
		_ = g.rdb.Del(ctx, "ban:"+ip, "strike:"+ip)
	}
	g.mu.Lock()
	delete(g.bans, ip)
	delete(g.strikes, ip)
	g.mu.Unlock()

	if g.db != nil {
		_, err := g.db.Exec(ctx, `DELETE FROM blocked_ips WHERE ip_address = $1`, ip)
		return err
	}
	return nil
}

func writeScaryWarning(w http.ResponseWriter, status int, ip, incidentID, classification, reason string, until time.Time) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Security-Intercept", incidentID)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":             "INTERCEPTED",
		"threat_level":       "CRITICAL",
		"incident_id":        incidentID,
		"client_ip":          ip,
		"classification":     classification,
		"rule_triggered":     reason,
		"warning":            "SECURITY NOTICE: Hostile automated probing, AI scraping, or unauthorized endpoint enumeration detected. Your IP address, HTTP fingerprint, and request telemetry have been permanently logged and quarantined.",
		"action_taken":       "IP_QUARANTINED",
		"quarantine_expires": until.UTC().Format(time.RFC3339),
		"telemetry_recorded": true,
	})
}

func newIncidentID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "inc_" + hex.EncodeToString(b)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
