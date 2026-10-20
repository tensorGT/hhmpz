package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/keywatch/keywatch-api/internal/crypto"
)

var unclaimedLiveRegex = regexp.MustCompile(`\b([a-z][a-z0-9_]{0,15}live_)[A-Za-z0-9_-]{16,64}\b`)

// CompiledRule is an active tenant rule with its compiled RE2 regex.
type CompiledRule struct {
	ID             string
	OrgID          string
	VerifierID     *string
	Prefix         string
	Regex          *regexp.Regexp
	MinEntropy     float64
	IgnorePrefixes []string
}

// VerifyJob represents a newly detected, deduplicated key ready for liveness verification.
// RawKey is held strictly in memory and never persisted.
type VerifyJob struct {
	FindingID       string
	OrgID           string
	VerifierID      string
	RawKey          string
	RedactedPreview string
	RepoFullName    string
	CommitSHA       string
	FilePath        string
	HTMLURL         string
}

// Service scans text patches against active tenant rules and deduplicates findings.
type Service struct {
	db        *pgxpool.Pool
	hashSalt  []byte
	logger    *slog.Logger
	jobQueue  chan<- VerifyJob

	mu             sync.RWMutex
	rules          []CompiledRule
	patchesScanned atomic.Int64
	matchesFound   atomic.Int64
	unclaimedFound atomic.Int64
}

func NewService(db *pgxpool.Pool, hashSalt []byte, jobQueue chan<- VerifyJob, logger *slog.Logger) *Service {
	return &Service{
		db:       db,
		hashSalt: hashSalt,
		jobQueue: jobQueue,
		logger:   logger,
	}
}

type ScannerStats struct {
	ActiveRules    int   `json:"active_rules"`
	VerifyQueueLen int   `json:"verify_queue_len"`
	VerifyQueueCap int   `json:"verify_queue_cap"`
	PatchesScanned int64 `json:"patches_scanned"`
	MatchesFound   int64 `json:"matches_found"`
	UnclaimedFound int64 `json:"unclaimed_found"`
}

func (s *Service) Stats() ScannerStats {
	s.mu.RLock()
	ruleCount := len(s.rules)
	s.mu.RUnlock()
	return ScannerStats{
		ActiveRules:    ruleCount,
		VerifyQueueLen: len(s.jobQueue),
		VerifyQueueCap: cap(s.jobQueue),
		PatchesScanned: s.patchesScanned.Load(),
		MatchesFound:   s.matchesFound.Load(),
		UnclaimedFound: s.unclaimedFound.Load(),
	}
}

// ActivePrefixes returns deduplicated literal prefixes from all enabled rules.
func (s *Service) ActivePrefixes() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]struct{}, len(s.rules))
	out := make([]string, 0, len(s.rules))
	for _, r := range s.rules {
		if r.Prefix == "" {
			continue
		}
		if _, ok := seen[r.Prefix]; !ok {
			seen[r.Prefix] = struct{}{}
			out = append(out, r.Prefix)
		}
	}
	return out
}

// StartRuleReloader loads active rules immediately and refreshes them periodically.
func (s *Service) StartRuleReloader(ctx context.Context, interval time.Duration) {
	if err := s.ReloadRules(ctx); err != nil {
		s.logger.Error("initial rule reload failed", "error", err)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.ReloadRules(ctx); err != nil {
				s.logger.Error("rule reload failed", "error", err)
			}
		}
	}
}

// ReloadRules fetches all enabled rules from Postgres and compiles their RE2 patterns.
func (s *Service) ReloadRules(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `
		SELECT id, org_id, verifier_id, prefix, regex_pattern, min_entropy, ignore_prefixes
		FROM key_rules
		WHERE is_enabled = TRUE
	`)
	if err != nil {
		return err
	}
	defer rows.Close()

	var loaded []CompiledRule
	for rows.Next() {
		var r CompiledRule
		var pattern string
		if err := rows.Scan(&r.ID, &r.OrgID, &r.VerifierID, &r.Prefix, &pattern, &r.MinEntropy, &r.IgnorePrefixes); err != nil {
			return err
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			s.logger.Warn("skipping invalid rule regex", "rule_id", r.ID, "error", err)
			continue
		}
		r.Regex = re
		loaded = append(loaded, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	s.rules = loaded
	s.mu.Unlock()
	return nil
}

// ScanPatch scans a single file patch/diff against all active tenant rules and unclaimed live_ keys.
func (s *Service) ScanPatch(ctx context.Context, repoFullName, commitSHA, filePath, htmlURL, authorEmail, authorName, patch string) {
	if patch == "" {
		return
	}
	s.patchesScanned.Add(1)

	s.mu.RLock()
	rules := s.rules
	s.mu.RUnlock()

	claimedKeys := make(map[string]struct{})
	for _, rule := range rules {
		// Fast literal prefix pre-filter before running regexes.
		if !strings.Contains(patch, rule.Prefix) {
			continue
		}

		matches := rule.Regex.FindAllString(patch, 25)
		for _, rawKey := range matches {
			claimedKeys[rawKey] = struct{}{}
			if shouldIgnore(rawKey, rule.IgnorePrefixes) {
				continue
			}
			if shannonEntropy(rawKey) < rule.MinEntropy {
				continue
			}

			keyHash := crypto.HashKey(s.hashSalt, rawKey)
			redacted := crypto.RedactKey(rule.Prefix, rawKey)

			var findingID string
			err := s.db.QueryRow(ctx, `
				INSERT INTO findings (org_id, rule_id, key_hash, redacted_preview, source, repo_full_name, commit_sha, file_path, html_url, status)
				VALUES ($1, $2, $3, $4, 'github', $5, $6, $7, $8, 'pending')
				ON CONFLICT (org_id, key_hash) DO NOTHING
				RETURNING id
			`, rule.OrgID, rule.ID, keyHash, redacted, repoFullName, commitSHA, filePath, htmlURL).Scan(&findingID)

			if errors.Is(err, pgx.ErrNoRows) {
				// Duplicate leak for this org + key_hash; already tracked.
				continue
			}
			if err != nil {
				s.logger.Error("failed to insert finding", "error", err, "rule_id", rule.ID)
				continue
			}
			s.matchesFound.Add(1)

			if authorEmail != "" || authorName != "" {
				_, _ = s.db.Exec(ctx, `
					INSERT INTO finding_attributions (finding_id, author_email, author_name)
					VALUES ($1, $2, $3)
					ON CONFLICT (finding_id) DO NOTHING
				`, findingID, authorEmail, authorName)
			}

			if rule.VerifierID == nil || *rule.VerifierID == "" {
				// No verifier configured: immediately enqueue outbox alert for this newly seen leak.
				outboxPayload, _ := json.Marshal(map[string]string{
					"finding_id":       findingID,
					"redacted_preview": redacted,
					"repo_full_name":   repoFullName,
					"commit_sha":       commitSHA,
					"file_path":        filePath,
					"html_url":         htmlURL,
					"status":           "detected",
				})
				if _, err := s.db.Exec(ctx, `
					INSERT INTO alert_outbox (org_id, finding_id, payload) VALUES ($1, $2, $3)
				`, rule.OrgID, findingID, outboxPayload); err != nil {
					s.logger.Error("failed to enqueue outbox alert", "error", err, "finding_id", findingID)
				}
				continue
			}

			job := VerifyJob{
				FindingID:       findingID,
				OrgID:           rule.OrgID,
				VerifierID:      *rule.VerifierID,
				RawKey:          rawKey,
				RedactedPreview: redacted,
				RepoFullName:    repoFullName,
				CommitSHA:       commitSHA,
				FilePath:        filePath,
				HTMLURL:         htmlURL,
			}

			select {
			case s.jobQueue <- job:
			default:
				s.logger.Warn("verifier queue full, dropping verification job", "finding_id", findingID)
			}
		}
	}

	s.scanUnclaimedLive(ctx, repoFullName, commitSHA, filePath, htmlURL, authorEmail, authorName, patch, claimedKeys)
}

func (s *Service) scanUnclaimedLive(ctx context.Context, repoFullName, commitSHA, filePath, htmlURL, authorEmail, authorName, patch string, claimedKeys map[string]struct{}) {
	if !strings.Contains(patch, "live_") {
		return
	}
	submatches := unclaimedLiveRegex.FindAllStringSubmatch(patch, 10)
	for _, sm := range submatches {
		rawKey, pfx := sm[0], sm[1]
		if _, claimed := claimedKeys[rawKey]; claimed {
			continue
		}
		ent := shannonEntropy(rawKey)
		if ent < 3.5 {
			continue
		}
		keyHash := crypto.HashKey(s.hashSalt, rawKey)
		redacted := crypto.RedactKey(pfx, rawKey)
		tag, err := s.db.Exec(ctx, `
			INSERT INTO unclaimed_findings (key_hash, prefix, redacted_preview, entropy, repo_full_name, commit_sha, file_path, html_url, author_email, author_name)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (key_hash) DO NOTHING
		`, keyHash, pfx, redacted, ent, repoFullName, commitSHA, filePath, htmlURL, authorEmail, authorName)
		if err == nil && tag.RowsAffected() > 0 {
			s.unclaimedFound.Add(1)
		}
	}
}

func shouldIgnore(rawKey string, ignorePrefixes []string) bool {
	for _, p := range ignorePrefixes {
		if p != "" && strings.HasPrefix(rawKey, p) {
			return true
		}
	}
	return false
}

// shannonEntropy computes Shannon entropy in bits per character.
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var entropy float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}
