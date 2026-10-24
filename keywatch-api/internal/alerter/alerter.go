package alerter

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/keywatch/keywatch-api/internal/crypto"
	"github.com/keywatch/keywatch-api/internal/netsec"
	"github.com/keywatch/keywatch-api/internal/store"
)

var ErrNotFound = errors.New("alert channel not found")

type Channel struct {
	ID          string    `json:"id"`
	OrgID       string    `json:"org_id"`
	ChannelType string    `json:"channel_type"` // webhook | slack
	Target      string    `json:"target"`
	IsEnabled   bool      `json:"is_enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

type CreateChannelInput struct {
	ChannelType string `json:"channel_type"` // webhook | slack
	Target      string `json:"target"`
	Secret      string `json:"secret"` // optional HMAC secret for webhook
}

type outboxItem struct {
	ID        string
	OrgID     string
	FindingID string
	Payload   []byte
	Attempts  int
}

type channelRow struct {
	ChannelType     string
	Target          string
	EncryptedSecret []byte
}

// Service manages alert channels, the Postgres outbox dispatcher, and live SSE subscribers.
type Service struct {
	db            *pgxpool.Pool
	encryptionKey []byte
	client        *http.Client
	logger        *slog.Logger

	sseMu sync.RWMutex
	subs  map[string]map[chan []byte]struct{}
}

func NewService(db *pgxpool.Pool, encryptionKey []byte, logger *slog.Logger) *Service {
	return &Service{
		db:            db,
		encryptionKey: encryptionKey,
		client:        netsec.NewSSRFSafeClient(5 * time.Second),
		logger:        logger,
		subs:          make(map[string]map[chan []byte]struct{}),
	}
}

// SetAllowLocalWebhooks permits loopback webhook targets in local development.
func (s *Service) SetAllowLocalWebhooks(allow bool) {
	s.client = netsec.NewWebhookClient(5*time.Second, allow)
}

func (s *Service) CreateChannel(ctx context.Context, orgID string, in CreateChannelInput) (*Channel, error) {
	in.ChannelType = strings.ToLower(strings.TrimSpace(in.ChannelType))
	in.Target = strings.TrimSpace(in.Target)
	if in.ChannelType != "webhook" && in.ChannelType != "slack" {
		return nil, fmt.Errorf("channel_type must be webhook or slack")
	}
	u, err := url.Parse(in.Target)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return nil, fmt.Errorf("target must be a valid http(s) URL")
	}
	if err := store.CheckOrgQuota(ctx, s.db, orgID, "alert_channels", "max_channels", 3); err != nil {
		return nil, err
	}

	var encSecret []byte
	if in.Secret != "" {
		encSecret, err = crypto.EncryptAESGCM(s.encryptionKey, []byte(in.Secret))
		if err != nil {
			return nil, fmt.Errorf("encrypt secret: %w", err)
		}
	}

	var ch Channel
	err = s.db.QueryRow(ctx, `
		INSERT INTO alert_channels (org_id, channel_type, target, encrypted_secret)
		VALUES ($1, $2, $3, $4)
		RETURNING id, org_id, channel_type, target, is_enabled, created_at
	`, orgID, in.ChannelType, in.Target, encSecret).Scan(
		&ch.ID, &ch.OrgID, &ch.ChannelType, &ch.Target, &ch.IsEnabled, &ch.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &ch, nil
}

func (s *Service) ListChannels(ctx context.Context, orgID string) ([]Channel, error) {
	rows, err := s.db.Query(ctx, `
		SELECT id, org_id, channel_type, target, is_enabled, created_at
		FROM alert_channels
		WHERE org_id = $1
		ORDER BY created_at DESC
	`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Channel{}
	for rows.Next() {
		var ch Channel
		if err := rows.Scan(&ch.ID, &ch.OrgID, &ch.ChannelType, &ch.Target, &ch.IsEnabled, &ch.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	return out, rows.Err()
}

func (s *Service) DeleteChannel(ctx context.Context, orgID, channelID string) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM alert_channels WHERE id = $1 AND org_id = $2`, channelID, orgID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Subscribe registers a buffered channel for live SSE events scoped to orgID.
func (s *Service) Subscribe(orgID string) chan []byte {
	ch := make(chan []byte, 32)
	s.sseMu.Lock()
	if s.subs[orgID] == nil {
		s.subs[orgID] = make(map[chan []byte]struct{})
	}
	s.subs[orgID][ch] = struct{}{}
	s.sseMu.Unlock()
	return ch
}

// Unsubscribe removes and closes an SSE subscriber channel.
func (s *Service) Unsubscribe(orgID string, ch chan []byte) {
	s.sseMu.Lock()
	if set, ok := s.subs[orgID]; ok {
		if _, exists := set[ch]; exists {
			delete(set, ch)
			close(ch)
		}
		if len(set) == 0 {
			delete(s.subs, orgID)
		}
	}
	s.sseMu.Unlock()
}

// Publish broadcasts a JSON payload to all active SSE clients for orgID.
func (s *Service) Publish(orgID string, payload []byte) {
	s.sseMu.RLock()
	set := s.subs[orgID]
	for ch := range set {
		select {
		case ch <- payload:
		default:
			// Slow consumer; drop frame rather than blocking dispatcher.
		}
	}
	s.sseMu.RUnlock()
}

// StartOutboxWorker polls alert_outbox and dispatches pending webhook/Slack alerts.
func (s *Service) StartOutboxWorker(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.processBatch(ctx)
		}
	}
}

func (s *Service) processBatch(ctx context.Context) {
	items, err := s.claimOutboxBatch(ctx)
	if err != nil || len(items) == 0 {
		return
	}

	// Perform external HTTP delivery outside the DB transaction so slow/failing
	// webhooks never hold Postgres row locks or pin pool connections.
	for _, it := range items {
		if it.Attempts == 0 {
			s.Publish(it.OrgID, it.Payload)
		}

		err := s.dispatchItem(ctx, it)
		if err == nil {
			_, _ = s.db.Exec(ctx, `UPDATE alert_outbox SET status = 'sent' WHERE id = $1`, it.ID)
			continue
		}

		attempts := it.Attempts + 1
		if attempts >= 5 {
			_, _ = s.db.Exec(ctx, `
				UPDATE alert_outbox SET status = 'failed', attempts = $1, last_error = $2 WHERE id = $3
			`, attempts, err.Error(), it.ID)
		} else {
			backoff := time.Duration(30<<uint(it.Attempts)) * time.Second
			_, _ = s.db.Exec(ctx, `
				UPDATE alert_outbox SET attempts = $1, next_run_at = $2, last_error = $3 WHERE id = $4
			`, attempts, time.Now().Add(backoff), err.Error(), it.ID)
		}
	}
}

func (s *Service) claimOutboxBatch(ctx context.Context) ([]outboxItem, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rows, err := tx.Query(ctx, `
		SELECT id, org_id, finding_id, payload, attempts
		FROM alert_outbox
		WHERE status = 'pending' AND next_run_at <= NOW()
		ORDER BY created_at ASC
		LIMIT 20
		FOR UPDATE SKIP LOCKED
	`)
	if err != nil {
		return nil, err
	}

	var items []outboxItem
	var ids []string
	for rows.Next() {
		var it outboxItem
		if err := rows.Scan(&it.ID, &it.OrgID, &it.FindingID, &it.Payload, &it.Attempts); err == nil {
			items = append(items, it)
			ids = append(ids, it.ID)
		}
	}
	rows.Close()
	if len(items) == 0 {
		return nil, nil
	}

	// Lease claimed rows for 60s before releasing the transaction.
	if _, err := tx.Exec(ctx, `
		UPDATE alert_outbox SET next_run_at = NOW() + INTERVAL '60 seconds' WHERE id = ANY($1)
	`, ids); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Service) dispatchItem(ctx context.Context, it outboxItem) error {
	rows, err := s.db.Query(ctx, `
		SELECT channel_type, target, encrypted_secret
		FROM alert_channels
		WHERE org_id = $1 AND is_enabled = TRUE
	`, it.OrgID)
	if err != nil {
		return err
	}
	defer rows.Close()

	var channels []channelRow
	for rows.Next() {
		var c channelRow
		if err := rows.Scan(&c.ChannelType, &c.Target, &c.EncryptedSecret); err != nil {
			return err
		}
		channels = append(channels, c)
	}
	if len(channels) == 0 {
		return nil
	}

	var firstErr error
	for _, ch := range channels {
		if err := s.sendToChannel(ctx, ch, it.Payload); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Service) sendToChannel(ctx context.Context, ch channelRow, rawPayload []byte) error {
	body := rawPayload
	if ch.ChannelType == "slack" {
		var p struct {
			RedactedPreview string `json:"redacted_preview"`
			RepoFullName    string `json:"repo_full_name"`
			FilePath        string `json:"file_path"`
			HTMLURL         string `json:"html_url"`
		}
		_ = json.Unmarshal(rawPayload, &p)
		slackMsg, _ := json.Marshal(map[string]string{
			"text": fmt.Sprintf(":rotating_light: *Live Key Leak Detected*\n*Key:* `%s`\n*Repo:* `%s` (`%s`)\n*Commit:* %s",
				p.RedactedPreview, p.RepoFullName, p.FilePath, p.HTMLURL),
		})
		body = slackMsg
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ch.Target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "KeyWatch-Alerter/1.0")

	if ch.ChannelType == "webhook" && len(ch.EncryptedSecret) > 0 {
		secret, err := crypto.DecryptAESGCM(s.encryptionKey, ch.EncryptedSecret)
		if err != nil {
			return fmt.Errorf("decrypt channel secret: %w", err)
		}
		mac := hmac.New(sha256.New, secret)
		mac.Write(body)
		req.Header.Set("X-KeyWatch-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("alert target returned status %d", resp.StatusCode)
	}
	return nil
}
