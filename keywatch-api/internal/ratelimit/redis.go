package ratelimit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keywatch/keywatch-api/internal/netsec"
	"github.com/redis/go-redis/v9"
)

const incrScriptSrc = `
local current = redis.call("INCR", KEYS[1])
if current == 1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
return current
`

var incrScript = redis.NewScript(incrScriptSrc)

type memCounter struct {
	count     int
	expiresAt time.Time
}

type memTicket struct {
	orgID     string
	expiresAt time.Time
}

// Limiter provides Redis-backed HTTP rate limiting and single-use SSE tickets,
// with an in-memory fallback when no Redis backend is configured.
type Limiter struct {
	store          *Store
	trustedProxies []netip.Prefix

	mu      sync.Mutex
	counts  map[string]*memCounter
	tickets map[string]memTicket
	revoked map[string]memRevoke
}

type memRevoke struct {
	before    int64
	expiresAt time.Time
}

// SetTrustedProxies configures CIDRs/IPs whose X-Forwarded-For headers are trusted.
func (l *Limiter) SetTrustedProxies(proxies []netip.Prefix) {
	l.trustedProxies = proxies
}

func New(redisAddr, redisPassword string) *Limiter {
	return NewFromConfig(redisAddr, redisPassword, "", "")
}

func NewFromConfig(redisAddr, redisPassword, upstashURL, upstashToken string) *Limiter {
	st := &Store{}
	if strings.TrimSpace(upstashURL) != "" && strings.TrimSpace(upstashToken) != "" {
		st.upstash = newUpstashClient(strings.TrimRight(strings.TrimSpace(upstashURL), "/"), strings.TrimSpace(upstashToken))
	} else if strings.TrimSpace(redisAddr) != "" {
		st.rdb = redis.NewClient(&redis.Options{
			Addr:     redisAddr,
			Password: redisPassword,
		})
	}
	return &Limiter{
		store:   st,
		counts:  make(map[string]*memCounter),
		tickets: make(map[string]memTicket),
		revoked: make(map[string]memRevoke),
	}
}

func (l *Limiter) Store() *Store {
	if l.store == nil || !l.store.Enabled() {
		return nil
	}
	return l.store
}

func (l *Limiter) Close() error {
	if l.store != nil && l.store.rdb != nil {
		return l.store.rdb.Close()
	}
	return nil
}

// Allow checks whether key is within limit for the given window.
func (l *Limiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, error) {
	if l.store.Enabled() {
		res, err := l.store.EvalInt(ctx, incrScript, incrScriptSrc, []string{"rl:" + key}, window.Milliseconds())
		if err != nil {
			// Fail open on transient Redis error rather than taking down the API.
			return true, err
		}
		return res <= limit, nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.counts) > 4096 {
		for k, v := range l.counts {
			if now.After(v.expiresAt) {
				delete(l.counts, k)
			}
		}
	}
	c, ok := l.counts[key]
	if !ok || now.After(c.expiresAt) {
		l.counts[key] = &memCounter{count: 1, expiresAt: now.Add(window)}
		return true, nil
	}
	c.count++
	return c.count <= limit, nil
}

// Middleware enforces per-IP rate limits on an HTTP handler.
func (l *Limiter) Middleware(bucket string, limit int, window time.Duration, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := netsec.ExtractClientIP(r, l.trustedProxies)
		allowed, _ := l.Allow(r.Context(), fmt.Sprintf("%s:%s", bucket, ip), limit, window)
		if !allowed {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", int(window.Seconds())))
			http.Error(w, `{"error":"rate limit exceeded"}`, http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

// IssueSSETicket creates a single-use 30-second ticket bound to orgID.
func (l *Limiter) IssueSSETicket(ctx context.Context, orgID string) (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	ticket := hex.EncodeToString(buf)

	if l.store.Enabled() {
		if err := l.store.Set(ctx, "sse_ticket:"+ticket, orgID, 30*time.Second); err != nil {
			return "", err
		}
		return ticket, nil
	}

	l.mu.Lock()
	now := time.Now()
	if len(l.tickets) > 1024 {
		for k, v := range l.tickets {
			if now.After(v.expiresAt) {
				delete(l.tickets, k)
			}
		}
	}
	l.tickets[ticket] = memTicket{orgID: orgID, expiresAt: now.Add(30 * time.Second)}
	l.mu.Unlock()
	return ticket, nil
}

// RedeemSSETicket validates and immediately deletes a single-use SSE ticket.
func (l *Limiter) RedeemSSETicket(ctx context.Context, ticket string) (string, bool) {
	if ticket == "" {
		return "", false
	}
	if l.store.Enabled() {
		orgID, err := l.store.GetDel(ctx, "sse_ticket:"+ticket)
		if err != nil || orgID == "" {
			return "", false
		}
		return orgID, true
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	mt, ok := l.tickets[ticket]
	if !ok {
		return "", false
	}
	delete(l.tickets, ticket)
	if time.Now().After(mt.expiresAt) {
		return "", false
	}
	return mt.orgID, true
}

func loginFailKey(accountType, email string) string {
	return "login_fail:" + accountType + ":" + strings.ToLower(strings.TrimSpace(email))
}

// RecordLoginFailure increments the per-account failure counter and returns the new count.
func (l *Limiter) RecordLoginFailure(ctx context.Context, accountType, email string, window time.Duration) int {
	key := loginFailKey(accountType, email)
	if l.store.Enabled() {
		res, err := l.store.EvalInt(ctx, incrScript, incrScriptSrc, []string{key}, window.Milliseconds())
		if err == nil {
			return res
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	c, ok := l.counts[key]
	if !ok || now.After(c.expiresAt) {
		l.counts[key] = &memCounter{count: 1, expiresAt: now.Add(window)}
		return 1
	}
	c.count++
	return c.count
}

// IsLoginLocked reports whether an account has reached maxFailures in the current window.
func (l *Limiter) IsLoginLocked(ctx context.Context, accountType, email string, maxFailures int) bool {
	key := loginFailKey(accountType, email)
	if l.store.Enabled() {
		val, err := l.store.GetInt(ctx, key)
		return err == nil && val >= int64(maxFailures)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	c, ok := l.counts[key]
	if !ok || time.Now().After(c.expiresAt) {
		return false
	}
	return c.count >= maxFailures
}

// ClearLoginFailures resets the per-account failure counter on successful login.
func (l *Limiter) ClearLoginFailures(ctx context.Context, accountType, email string) {
	key := loginFailKey(accountType, email)
	if l.store.Enabled() {
		_ = l.store.Del(ctx, key)
		return
	}
	l.mu.Lock()
	delete(l.counts, key)
	l.mu.Unlock()
}

// RevokeBefore invalidates any JWT for scope:id issued at or before the current time.
func (l *Limiter) RevokeBefore(ctx context.Context, scope, id string, ttl time.Duration) {
	if scope == "" || id == "" {
		return
	}
	key := "revoked_before:" + scope + ":" + id
	nowUnix := time.Now().Unix()

	if l.store.Enabled() {
		_ = l.store.Set(ctx, key, strconv.FormatInt(nowUnix, 10), ttl)
		return
	}

	l.mu.Lock()
	now := time.Now()
	if len(l.revoked) > 4096 {
		for k, v := range l.revoked {
			if now.After(v.expiresAt) {
				delete(l.revoked, k)
			}
		}
	}
	l.revoked[key] = memRevoke{before: nowUnix, expiresAt: now.Add(ttl)}
	l.mu.Unlock()
}

// IsRevoked returns true if a token issued at issuedAt was invalidated by RevokeBefore.
func (l *Limiter) IsRevoked(ctx context.Context, scope, id string, issuedAt time.Time) bool {
	if scope == "" || id == "" {
		return false
	}
	key := "revoked_before:" + scope + ":" + id

	if l.store.Enabled() {
		cutoff, err := l.store.GetInt(ctx, key)
		if err != nil {
			return false
		}
		return issuedAt.Unix() <= cutoff
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.revoked[key]
	if !ok || time.Now().After(rec.expiresAt) {
		return false
	}
	return issuedAt.Unix() <= rec.before
}
