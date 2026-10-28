package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/keywatch/keywatch-api/internal/scanner"
)

type ghEvent struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Repo  struct {
		Name string `json:"name"`
	} `json:"repo"`
	Payload struct {
		Commits []struct {
			SHA string `json:"sha"`
		} `json:"commits"`
		Head string `json:"head"`
	} `json:"payload"`
}

type ghCommit struct {
	SHA     string `json:"sha"`
	HTMLURL string `json:"html_url"`
	Commit  struct {
		Author struct {
			Name  string `json:"name"`
			Email string `json:"email"`
		} `json:"author"`
	} `json:"commit"`
	Files []struct {
		Filename string `json:"filename"`
		Patch    string `json:"patch"`
	} `json:"files"`
}

type commitTask struct {
	repo string
	sha  string
}

type tokenBudget struct {
	token     string
	remaining atomic.Int64
	limit     atomic.Int64
	resetUnix atomic.Int64
}

// Poller streams public GitHub PushEvents using ETag conditional requests,
// polls public Gists, and runs Code Search for active tenant prefixes.
type Poller struct {
	tokens  []string
	budgets []*tokenBudget
	tokenIx atomic.Uint64
	client  *http.Client
	scanner *scanner.Service
	logger  *slog.Logger

	etag               string
	gistETag           string
	tasks              chan commitTask
	seenMu             sync.Mutex
	seenIDs            map[string]struct{}
	lastPollUnix       atomic.Int64
	lastPollStatus     atomic.Int64
	pollIntervalSecs   atomic.Int64
	eventsPolls        atomic.Int64
	events304Hits      atomic.Int64
	pushEventsSeen     atomic.Int64
	commitsQueued      atomic.Int64
	commitsDropped     atomic.Int64
	commitsFetched     atomic.Int64
	commitErrors       atomic.Int64
	gistPolls          atomic.Int64
	gistsFetched       atomic.Int64
	codeSearchPolls    atomic.Int64
	codeSearchHits     atomic.Int64
	rateLimitRemaining atomic.Int64
	rateLimitLimit     atomic.Int64
	rateLimitResetUnix atomic.Int64

	recentMu      sync.Mutex
	recentCommits []RecentCommit

	paceMu        sync.Mutex
	nextFetchAt   time.Time
	currentPaceMs atomic.Int64
	searchIx      int
}

type RecentCommit struct {
	Repo      string    `json:"repo"`
	SHA       string    `json:"sha"`
	Files     int       `json:"files"`
	ScannedAt time.Time `json:"scanned_at"`
}

type PollerStats struct {
	TokenCount         int            `json:"token_count"`
	TaskQueueLen       int            `json:"task_queue_len"`
	TaskQueueCap       int            `json:"task_queue_cap"`
	PollIntervalSecs   int64          `json:"poll_interval_secs"`
	CurrentPaceMs      int64          `json:"current_pace_ms"`
	LastPollAt         *time.Time     `json:"last_poll_at,omitempty"`
	LastPollStatus     int            `json:"last_poll_status"`
	EventsPolls        int64          `json:"events_polls"`
	Events304Hits      int64          `json:"events_304_hits"`
	PushEventsSeen     int64          `json:"push_events_seen"`
	CommitsQueued      int64          `json:"commits_queued"`
	CommitsDropped     int64          `json:"commits_dropped"`
	CommitsFetched     int64          `json:"commits_fetched"`
	CommitErrors       int64          `json:"commit_errors"`
	GistPolls          int64          `json:"gist_polls"`
	GistsFetched       int64          `json:"gists_fetched"`
	CodeSearchPolls    int64          `json:"code_search_polls"`
	CodeSearchHits     int64          `json:"code_search_hits"`
	RateLimitRemaining int64          `json:"rate_limit_remaining"`
	RateLimitLimit     int64          `json:"rate_limit_limit"`
	RateLimitResetAt   *time.Time     `json:"rate_limit_reset_at,omitempty"`
	RecentCommits      []RecentCommit `json:"recent_commits"`
}

func (p *Poller) Stats() PollerStats {
	p.recentMu.Lock()
	recent := make([]RecentCommit, len(p.recentCommits))
	copy(recent, p.recentCommits)
	p.recentMu.Unlock()

	st := PollerStats{
		TokenCount:         len(p.tokens),
		TaskQueueLen:       len(p.tasks),
		TaskQueueCap:       cap(p.tasks),
		PollIntervalSecs:   p.pollIntervalSecs.Load(),
		CurrentPaceMs:      p.currentPaceMs.Load(),
		LastPollStatus:     int(p.lastPollStatus.Load()),
		EventsPolls:        p.eventsPolls.Load(),
		Events304Hits:      p.events304Hits.Load(),
		PushEventsSeen:     p.pushEventsSeen.Load(),
		CommitsQueued:      p.commitsQueued.Load(),
		CommitsDropped:     p.commitsDropped.Load(),
		CommitsFetched:     p.commitsFetched.Load(),
		CommitErrors:       p.commitErrors.Load(),
		GistPolls:          p.gistPolls.Load(),
		GistsFetched:       p.gistsFetched.Load(),
		CodeSearchPolls:    p.codeSearchPolls.Load(),
		CodeSearchHits:     p.codeSearchHits.Load(),
		RateLimitRemaining: p.rateLimitRemaining.Load(),
		RateLimitLimit:     p.rateLimitLimit.Load(),
		RecentCommits:      recent,
	}
	if ts := p.lastPollUnix.Load(); ts > 0 {
		t := time.Unix(ts, 0).UTC()
		st.LastPollAt = &t
	}
	if rs := p.rateLimitResetUnix.Load(); rs > 0 {
		t := time.Unix(rs, 0).UTC()
		st.RateLimitResetAt = &t
	}
	return st
}

func NewPoller(tokens []string, sc *scanner.Service, logger *slog.Logger) *Poller {
	budgets := make([]*tokenBudget, 0, len(tokens))
	for _, t := range tokens {
		b := &tokenBudget{token: t}
		b.remaining.Store(5000)
		b.limit.Store(5000)
		budgets = append(budgets, b)
	}
	return &Poller{
		tokens:  tokens,
		budgets: budgets,
		client:  &http.Client{Timeout: 10 * time.Second},
		scanner: sc,
		logger:  logger,
		tasks:   make(chan commitTask, 512),
		seenIDs: make(map[string]struct{}),
	}
}

// Start runs the event poller and commit-fetch workers until ctx is cancelled.
func (p *Poller) Start(ctx context.Context, fetchWorkers int) {
	if len(p.tokens) == 0 {
		p.logger.Warn("GITHUB_TOKENS not set; GitHub poller running in idle mode (set GITHUB_TOKENS to enable scanning)")
		<-ctx.Done()
		return
	}

	var wg sync.WaitGroup
	for i := 0; i < fetchWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.commitWorker(ctx)
		}()
	}

	p.logger.Info("github poller started", "tokens", len(p.tokens), "workers", fetchWorkers)
	go p.pollGistsLoop(ctx)
	go p.pollCodeSearchLoop(ctx)
	for {
		wait := p.pollOnce(ctx)
		select {
		case <-ctx.Done():
			close(p.tasks)
			wg.Wait()
			return
		case <-time.After(wait):
		}
	}
}

func (p *Poller) pollOnce(ctx context.Context) time.Duration {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/events?per_page=100", nil)
	if err != nil {
		return 10 * time.Second
	}
	tokenIdx := p.applyHeaders(req)
	if p.etag != "" {
		req.Header.Set("If-None-Match", p.etag)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		p.logger.Warn("github events request failed", "error", err)
		return 10 * time.Second
	}
	defer resp.Body.Close()

	p.eventsPolls.Add(1)
	p.lastPollUnix.Store(time.Now().Unix())
	p.lastPollStatus.Store(int64(resp.StatusCode))
	p.recordRateLimitForToken(tokenIdx, resp.Header)

	// Poll every 5s using ETag conditional requests (304s do not consume rate limit).
	pollWait := 5 * time.Second
	p.pollIntervalSecs.Store(int64(pollWait.Seconds()))

	if resp.StatusCode == http.StatusNotModified {
		p.events304Hits.Add(1)
		return pollWait
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		p.logger.Warn("github rate limited", "status", resp.StatusCode)
		return 60 * time.Second
	}
	if resp.StatusCode != http.StatusOK {
		p.logger.Warn("github events unexpected status", "status", resp.StatusCode)
		return pollWait
	}

	if newETag := resp.Header.Get("ETag"); newETag != "" {
		p.etag = newETag
	}

	var events []ghEvent
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&events); err != nil {
		p.logger.Warn("decode github events failed", "error", err)
		return pollWait
	}

	for _, ev := range events {
		if ev.Type != "PushEvent" || p.markSeen(ev.ID) {
			continue
		}
		p.pushEventsSeen.Add(1)
		if len(ev.Payload.Commits) > 0 {
			for _, c := range ev.Payload.Commits {
				p.enqueueCommit(ev.Repo.Name, c.SHA)
			}
		} else if ev.Payload.Head != "" {
			p.enqueueCommit(ev.Repo.Name, ev.Payload.Head)
		}
	}

	return pollWait
}

func (p *Poller) enqueueCommit(repo, sha string) {
	if repo == "" || sha == "" {
		return
	}
	select {
	case p.tasks <- commitTask{repo: repo, sha: sha}:
		p.commitsQueued.Add(1)
	default:
		p.commitsDropped.Add(1)
		// Backpressure: drop oldest/excess commits rather than blocking the poller.
	}
}

func (p *Poller) commitWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case task, ok := <-p.tasks:
			if !ok {
				return
			}
			p.fetchAndScanCommit(ctx, task)
		}
	}
}

func (p *Poller) paceCommitFetch(ctx context.Context) bool {
	nowUnix := time.Now().Unix()
	var totalRatePerSec float64
	var earliestReset int64

	// Compute dynamic sustainable rate across all tokens:
	// rate = sum( (remaining - 50 headroom) / secondsUntilReset )
	for _, b := range p.budgets {
		rem := b.remaining.Load()
		rst := b.resetUnix.Load()
		if rst > 0 && nowUnix >= rst {
			rem = b.limit.Load()
			b.remaining.Store(rem)
			rst = nowUnix + 3600
		}
		if rst > 0 && (earliestReset == 0 || rst < earliestReset) {
			earliestReset = rst
		}
		usable := rem - 50
		if usable <= 0 {
			continue
		}
		secsLeft := int64(3600)
		if rst > nowUnix {
			secsLeft = rst - nowUnix
		}
		if secsLeft < 10 {
			secsLeft = 10
		}
		totalRatePerSec += float64(usable) / float64(secsLeft)
	}

	// If all tokens are below the 50-req safety buffer, pause until reset (max 15s per check).
	if totalRatePerSec <= 0 {
		wait := 15 * time.Second
		if earliestReset > nowUnix {
			if d := time.Until(time.Unix(earliestReset, 0)); d < wait {
				wait = d
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
		return true
	}

	interval := time.Duration(float64(time.Second) / totalRatePerSec)
	if interval < 15*time.Millisecond {
		interval = 15 * time.Millisecond
	}
	if interval > 2*time.Second {
		interval = 2 * time.Second
	}
	p.currentPaceMs.Store(interval.Milliseconds())

	p.paceMu.Lock()
	now := time.Now()
	if p.nextFetchAt.Before(now) {
		p.nextFetchAt = now
	}
	wait := p.nextFetchAt.Sub(now)
	p.nextFetchAt = p.nextFetchAt.Add(interval)
	p.paceMu.Unlock()

	if wait > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
	return true
}

func (p *Poller) fetchAndScanCommit(ctx context.Context, task commitTask) {
	if !p.paceCommitFetch(ctx) {
		return
	}
	url := fmt.Sprintf("https://api.github.com/repos/%s/commits/%s", task.repo, task.sha)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return
	}
	tokenIdx := p.applyHeaders(req)

	resp, err := p.client.Do(req)
	if err != nil {
		p.commitErrors.Add(1)
		return
	}
	defer resp.Body.Close()
	p.recordRateLimitForToken(tokenIdx, resp.Header)

	if resp.StatusCode != http.StatusOK {
		p.commitErrors.Add(1)
		return
	}

	var commit ghCommit
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&commit); err != nil {
		p.commitErrors.Add(1)
		return
	}

	p.commitsFetched.Add(1)
	p.recordRecent(task.repo, commit.SHA, len(commit.Files))

	for _, f := range commit.Files {
		if f.Patch == "" {
			continue
		}
		p.scanner.ScanPatch(ctx, task.repo, commit.SHA, f.Filename, commit.HTMLURL, commit.Commit.Author.Email, commit.Commit.Author.Name, f.Patch)
	}
}

func (p *Poller) recordRateLimitForToken(tokenIdx int, h http.Header) {
	rem, remErr := strconv.ParseInt(h.Get("X-RateLimit-Remaining"), 10, 64)
	lim, limErr := strconv.ParseInt(h.Get("X-RateLimit-Limit"), 10, 64)
	rst, rstErr := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64)

	if tokenIdx >= 0 && tokenIdx < len(p.budgets) {
		b := p.budgets[tokenIdx]
		if remErr == nil {
			b.remaining.Store(rem)
		}
		if limErr == nil {
			b.limit.Store(lim)
		}
		if rstErr == nil {
			b.resetUnix.Store(rst)
		}
	}

	// Aggregate across all tokens for dashboard telemetry and pacing.
	var totalRem, totalLim, earliestReset int64
	for _, b := range p.budgets {
		totalRem += b.remaining.Load()
		totalLim += b.limit.Load()
		if r := b.resetUnix.Load(); r > 0 && (earliestReset == 0 || r < earliestReset) {
			earliestReset = r
		}
	}
	if totalLim > 0 {
		p.rateLimitRemaining.Store(totalRem)
		p.rateLimitLimit.Store(totalLim)
	} else if remErr == nil {
		p.rateLimitRemaining.Store(rem)
	}
	if earliestReset > 0 {
		p.rateLimitResetUnix.Store(earliestReset)
	} else if rstErr == nil {
		p.rateLimitResetUnix.Store(rst)
	}
}

func (p *Poller) recordRecent(repo, sha string, files int) {
	if len(sha) > 10 {
		sha = sha[:10]
	}
	p.recentMu.Lock()
	p.recentCommits = append([]RecentCommit{{
		Repo:      repo,
		SHA:       sha,
		Files:     files,
		ScannedAt: time.Now().UTC(),
	}}, p.recentCommits...)
	if len(p.recentCommits) > 25 {
		p.recentCommits = p.recentCommits[:25]
	}
	p.recentMu.Unlock()
}

func (p *Poller) applyHeaders(req *http.Request) int {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "KeyWatch-Scanner/1.0")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if len(p.budgets) == 0 {
		return -1
	}

	now := time.Now().Unix()
	n := uint64(len(p.budgets))
	start := p.tokenIx.Add(1)
	bestIdx := int(start % n)
	var bestRem int64 = -1

	// Pick the next token with >= 100 remaining (or whose reset has passed);
	// fall back to whichever token has the highest remaining budget.
	for i := uint64(0); i < n; i++ {
		idx := int((start + i) % n)
		b := p.budgets[idx]
		rem := b.remaining.Load()
		if rst := b.resetUnix.Load(); rst > 0 && now >= rst {
			rem = b.limit.Load()
			b.remaining.Store(rem)
		}
		if rem >= 100 {
			bestIdx = idx
			break
		}
		if rem > bestRem {
			bestRem = rem
			bestIdx = idx
		}
	}

	req.Header.Set("Authorization", "Bearer "+p.budgets[bestIdx].token)
	return bestIdx
}

func (p *Poller) markSeen(eventID string) bool {
	p.seenMu.Lock()
	defer p.seenMu.Unlock()
	if _, exists := p.seenIDs[eventID]; exists {
		return true
	}
	if len(p.seenIDs) > 5000 {
		clear(p.seenIDs)
	}
	p.seenIDs[eventID] = struct{}{}
	return false
}

func parsePollInterval(raw string, fallback time.Duration) time.Duration {
	if raw == "" {
		return fallback
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 {
		return fallback
	}
	return time.Duration(secs) * time.Second
}

type ghGist struct {
	ID      string `json:"id"`
	HTMLURL string `json:"html_url"`
	Files   map[string]struct {
		Filename string `json:"filename"`
		RawURL   string `json:"raw_url"`
		Size     int    `json:"size"`
	} `json:"files"`
}

func (p *Poller) pollGistsLoop(ctx context.Context) {
	for {
		wait := p.pollGistsOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (p *Poller) pollGistsOnce(ctx context.Context) time.Duration {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/gists/public?per_page=30", nil)
	if err != nil {
		return 30 * time.Second
	}
	tokenIdx := p.applyHeaders(req)
	if p.gistETag != "" {
		req.Header.Set("If-None-Match", p.gistETag)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return 30 * time.Second
	}
	defer resp.Body.Close()
	p.gistPolls.Add(1)
	p.recordRateLimitForToken(tokenIdx, resp.Header)

	if resp.StatusCode == http.StatusNotModified {
		return 10 * time.Second
	}
	if resp.StatusCode != http.StatusOK {
		return 30 * time.Second
	}
	if newETag := resp.Header.Get("ETag"); newETag != "" {
		p.gistETag = newETag
	}

	var gists []ghGist
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&gists); err != nil {
		return 30 * time.Second
	}

	for _, g := range gists {
		if p.markSeen("gist:" + g.ID) {
			continue
		}
		for _, f := range g.Files {
			if f.RawURL == "" || f.Size > 512*1024 {
				continue
			}
			rawReq, err := http.NewRequestWithContext(ctx, http.MethodGet, f.RawURL, nil)
			if err != nil {
				continue
			}
			rawResp, err := p.client.Do(rawReq)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(rawResp.Body, 512*1024))
			rawResp.Body.Close()
			if len(body) > 0 {
				p.gistsFetched.Add(1)
				p.scanner.ScanPatch(ctx, "gist/"+g.ID, g.ID, f.Filename, g.HTMLURL, "", "", string(body))
			}
		}
	}
	return 10 * time.Second
}

type ghCodeSearchResp struct {
	Items []struct {
		Name       string `json:"name"`
		Path       string `json:"path"`
		SHA        string `json:"sha"`
		HTMLURL    string `json:"html_url"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	} `json:"items"`
}

func (p *Poller) pollCodeSearchLoop(ctx context.Context) {
	// Wait briefly for initial rule reload on startup.
	select {
	case <-ctx.Done():
		return
	case <-time.After(3 * time.Second):
	}

	for {
		wait := p.pollCodeSearchOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (p *Poller) pollCodeSearchOnce(ctx context.Context) time.Duration {
	prefixes := p.scanner.ActivePrefixes()
	if len(prefixes) == 0 {
		return 10 * time.Second
	}

	prefix := prefixes[p.searchIx%len(prefixes)]
	p.searchIx++

	searchURL := "https://api.github.com/search/code?q=" + url.QueryEscape(`"`+prefix+`"`) + "&sort=indexed&order=desc&per_page=30"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, searchURL, nil)
	if err != nil {
		return 10 * time.Second
	}
	p.applyHeaders(req)

	resp, err := p.client.Do(req)
	if err != nil {
		return 10 * time.Second
	}
	defer resp.Body.Close()
	p.codeSearchPolls.Add(1)

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		p.logger.Warn("github code search rate limited", "status", resp.StatusCode)
		return 30 * time.Second
	}
	if resp.StatusCode != http.StatusOK {
		return 15 * time.Second
	}

	var doc ghCodeSearchResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&doc); err != nil {
		return 10 * time.Second
	}

	for _, item := range doc.Items {
		key := "code:" + item.Repository.FullName + ":" + item.Path + ":" + item.SHA
		if p.markSeen(key) {
			continue
		}
		rawURL := blobToRawURL(item.HTMLURL)
		if rawURL == "" {
			continue
		}
		rawReq, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			continue
		}
		rawResp, err := p.client.Do(rawReq)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(rawResp.Body, 512*1024))
		rawResp.Body.Close()
		if len(body) > 0 {
			p.codeSearchHits.Add(1)
			p.scanner.ScanPatch(ctx, item.Repository.FullName, item.SHA, item.Path, item.HTMLURL, "", "", string(body))
		}
	}

	// Safely under GitHub's 10 req/min Code Search limit per token.
	n := len(p.tokens)
	if n < 1 {
		n = 1
	}
	return (8 * time.Second) / time.Duration(n)
}

func blobToRawURL(htmlURL string) string {
	// https://github.com/owner/repo/blob/<sha>/path -> https://raw.githubusercontent.com/owner/repo/<sha>/path
	const prefix = "https://github.com/"
	if !strings.HasPrefix(htmlURL, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(htmlURL, prefix)
	replaced := strings.Replace(rest, "/blob/", "/", 1)
	if replaced == rest {
		return ""
	}
	return "https://raw.githubusercontent.com/" + replaced
}
