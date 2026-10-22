package verifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/keywatch/keywatch-api/internal/crypto"
	"github.com/keywatch/keywatch-api/internal/netsec"
	"github.com/keywatch/keywatch-api/internal/scanner"
)

type verifierConfig struct {
	ID              string
	DomainVerified  bool
	IsActive        bool
	Strategy        string
	EndpointURL     string
	HTTPMethod      string
	AuthHeaderName  *string
	AuthPrefix      *string
	ExpectedStatus  int
	EncryptedSecret []byte
}

type circuitState struct {
	failures  int
	openUntil time.Time
	lastCall  time.Time
}

// WorkerPool processes deduplicated VerifyJobs using an SSRF-safe HTTP client.
type WorkerPool struct {
	db            *pgxpool.Pool
	encryptionKey []byte
	client        *http.Client
	logger        *slog.Logger
	jobs          <-chan scanner.VerifyJob

	mu       sync.Mutex
	circuits map[string]*circuitState
}

func NewWorkerPool(db *pgxpool.Pool, encryptionKey []byte, jobs <-chan scanner.VerifyJob, logger *slog.Logger) *WorkerPool {
	return &WorkerPool{
		db:            db,
		encryptionKey: encryptionKey,
		client:        netsec.NewSSRFSafeClient(3 * time.Second),
		logger:        logger,
		jobs:          jobs,
		circuits:      make(map[string]*circuitState),
	}
}

// Start launches n worker goroutines and blocks until ctx is cancelled.
func (wp *WorkerPool) Start(ctx context.Context, workers int) {
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case job, ok := <-wp.jobs:
					if !ok {
						return
					}
					wp.processJob(ctx, job)
				}
			}
		}()
	}
	wg.Wait()
}

func (wp *WorkerPool) processJob(ctx context.Context, job scanner.VerifyJob) {
	var v verifierConfig
	err := wp.db.QueryRow(ctx, `
		SELECT id, domain_verified, is_active, strategy, endpoint_url, http_method,
		       auth_header_name, auth_prefix, expected_status, encrypted_secret
		FROM verifiers
		WHERE id = $1 AND org_id = $2
	`, job.VerifierID, job.OrgID).Scan(
		&v.ID, &v.DomainVerified, &v.IsActive, &v.Strategy, &v.EndpointURL, &v.HTTPMethod,
		&v.AuthHeaderName, &v.AuthPrefix, &v.ExpectedStatus, &v.EncryptedSecret,
	)
	if err != nil {
		wp.logger.Error("load verifier failed", "verifier_id", job.VerifierID, "error", err)
		wp.updateFindingStatus(ctx, job, "error")
		return
	}

	if !v.DomainVerified || !v.IsActive {
		wp.logger.Warn("skipping unverified or inactive verifier", "verifier_id", v.ID)
		wp.updateFindingStatus(ctx, job, "error")
		return
	}

	if !wp.allowCall(v.ID) {
		wp.logger.Warn("circuit open for verifier", "verifier_id", v.ID)
		wp.updateFindingStatus(ctx, job, "error")
		return
	}

	var status string
	var probeErr error
	switch v.Strategy {
	case "partner_webhook":
		status, probeErr = wp.callPartnerWebhook(ctx, v, job)
	case "readonly_probe":
		status, probeErr = wp.callReadOnlyProbe(ctx, v, job)
	default:
		probeErr = fmt.Errorf("unknown strategy %q", v.Strategy)
	}

	if probeErr != nil {
		wp.recordFailure(v.ID)
		wp.logger.Warn("verification probe error", "verifier_id", v.ID, "finding_id", job.FindingID, "error", probeErr)
		wp.updateFindingStatus(ctx, job, "error")
		return
	}

	wp.recordSuccess(v.ID)
	wp.updateFindingStatus(ctx, job, status)
}

func (wp *WorkerPool) callPartnerWebhook(ctx context.Context, v verifierConfig, job scanner.VerifyJob) (string, error) {
	payload := map[string]string{
		"finding_id":       job.FindingID,
		"key":              job.RawKey,
		"redacted_preview": job.RedactedPreview,
		"repo_full_name":   job.RepoFullName,
		"commit_sha":       job.CommitSHA,
		"file_path":        job.FilePath,
		"html_url":         job.HTMLURL,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "error", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.EndpointURL, bytes.NewReader(body))
	if err != nil {
		return "error", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "KeyWatch-Verifier/1.0")

	if len(v.EncryptedSecret) > 0 {
		secret, err := crypto.DecryptAESGCM(wp.encryptionKey, v.EncryptedSecret)
		if err != nil {
			return "error", fmt.Errorf("decrypt webhook secret: %w", err)
		}
		mac := hmac.New(sha256.New, secret)
		mac.Write(body)
		req.Header.Set("X-KeyWatch-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := wp.client.Do(req)
	if err != nil {
		return "error", err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 500 {
		return "error", fmt.Errorf("webhook returned %d", resp.StatusCode)
	}

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var parsed struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err == nil {
		switch strings.ToLower(parsed.Status) {
		case "live", "revoked", "invalid":
			return strings.ToLower(parsed.Status), nil
		}
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return "live", nil
	}
	return "invalid", nil
}

func (wp *WorkerPool) callReadOnlyProbe(ctx context.Context, v verifierConfig, job scanner.VerifyJob) (string, error) {
	if v.HTTPMethod != http.MethodGet && v.HTTPMethod != http.MethodHead {
		return "error", fmt.Errorf("disallowed method %s", v.HTTPMethod)
	}

	req, err := http.NewRequestWithContext(ctx, v.HTTPMethod, v.EndpointURL, nil)
	if err != nil {
		return "error", err
	}
	req.Header.Set("User-Agent", "KeyWatch-Verifier/1.0")

	headerName := "Authorization"
	if v.AuthHeaderName != nil && strings.TrimSpace(*v.AuthHeaderName) != "" {
		headerName = strings.TrimSpace(*v.AuthHeaderName)
	}
	prefix := "Bearer "
	if v.AuthPrefix != nil {
		prefix = *v.AuthPrefix
	}
	req.Header.Set(headerName, prefix+job.RawKey)

	resp, err := wp.client.Do(req)
	if err != nil {
		return "error", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))

	if resp.StatusCode >= 500 {
		return "error", fmt.Errorf("probe returned %d", resp.StatusCode)
	}
	if resp.StatusCode == v.ExpectedStatus {
		return "live", nil
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "revoked", nil
	}
	return "invalid", nil
}

func (wp *WorkerPool) updateFindingStatus(ctx context.Context, job scanner.VerifyJob, status string) {
	tx, err := wp.db.Begin(ctx)
	if err != nil {
		wp.logger.Error("begin status tx failed", "error", err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		UPDATE findings SET status = $1, verified_at = NOW() WHERE id = $2
	`, status, job.FindingID); err != nil {
		wp.logger.Error("update finding status failed", "error", err)
		return
	}

	if status == "live" {
		outboxPayload, _ := json.Marshal(map[string]string{
			"finding_id":       job.FindingID,
			"redacted_preview": job.RedactedPreview,
			"repo_full_name":   job.RepoFullName,
			"commit_sha":       job.CommitSHA,
			"file_path":        job.FilePath,
			"html_url":         job.HTMLURL,
			"status":           status,
		})
		if _, err := tx.Exec(ctx, `
			INSERT INTO alert_outbox (org_id, finding_id, payload) VALUES ($1, $2, $3)
		`, job.OrgID, job.FindingID, outboxPayload); err != nil {
			wp.logger.Error("insert alert_outbox failed", "error", err)
			return
		}
	}

	if err := tx.Commit(ctx); err != nil {
		wp.logger.Error("commit status tx failed", "error", err)
	}
}

func (wp *WorkerPool) allowCall(verifierID string) bool {
	wp.mu.Lock()
	defer wp.mu.Unlock()

	cs, ok := wp.circuits[verifierID]
	if !ok {
		cs = &circuitState{}
		wp.circuits[verifierID] = cs
	}
	now := time.Now()
	if now.Before(cs.openUntil) {
		return false
	}
	// Simple per-verifier rate limit: max 5 req/sec.
	if wait := cs.lastCall.Add(200 * time.Millisecond).Sub(now); wait > 0 {
		wp.mu.Unlock()
		time.Sleep(wait)
		wp.mu.Lock()
	}
	cs.lastCall = time.Now()
	return true
}

func (wp *WorkerPool) recordFailure(verifierID string) {
	wp.mu.Lock()
	defer wp.mu.Unlock()
	cs := wp.circuits[verifierID]
	if cs == nil {
		return
	}
	cs.failures++
	if cs.failures >= 5 {
		cs.openUntil = time.Now().Add(60 * time.Second)
		cs.failures = 0
	}
}

func (wp *WorkerPool) recordSuccess(verifierID string) {
	wp.mu.Lock()
	defer wp.mu.Unlock()
	if cs := wp.circuits[verifierID]; cs != nil {
		cs.failures = 0
	}
}

type CircuitSnapshot struct {
	VerifierID string     `json:"verifier_id"`
	Failures   int        `json:"failures"`
	OpenUntil  *time.Time `json:"open_until,omitempty"`
	IsOpen     bool       `json:"is_open"`
}

func (wp *WorkerPool) CircuitStates() []CircuitSnapshot {
	wp.mu.Lock()
	defer wp.mu.Unlock()
	now := time.Now()
	out := make([]CircuitSnapshot, 0, len(wp.circuits))
	for id, cs := range wp.circuits {
		snap := CircuitSnapshot{
			VerifierID: id,
			Failures:   cs.failures,
			IsOpen:     now.Before(cs.openUntil),
		}
		if snap.IsOpen {
			t := cs.openUntil.UTC()
			snap.OpenUntil = &t
		}
		out = append(out, snap)
	}
	return out
}
