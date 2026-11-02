package ratelimit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

var ErrRedisNotFound = errors.New("redis key not found")

type upstashClient struct {
	baseURL string
	token   string
	client  *http.Client
}

func newUpstashClient(baseURL, token string) *upstashClient {
	return &upstashClient{
		baseURL: baseURL,
		token:   token,
		client:  &http.Client{Timeout: 3 * time.Second},
	}
}

type upstashResp struct {
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
}

func (u *upstashClient) do(ctx context.Context, args ...any) (json.RawMessage, error) {
	body, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.baseURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+u.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstash status %d: %s", resp.StatusCode, string(raw))
	}
	var parsed upstashResp
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	if parsed.Error != "" {
		return nil, errors.New(parsed.Error)
	}
	return parsed.Result, nil
}

// Store provides a unified Redis command surface backed by either go-redis (TCP)
// or Upstash Redis REST API.
type Store struct {
	rdb     *redis.Client
	upstash *upstashClient
}

func (s *Store) Enabled() bool {
	return s != nil && (s.rdb != nil || s.upstash != nil)
}

func (s *Store) EvalInt(ctx context.Context, script *redis.Script, luaSrc string, keys []string, args ...any) (int, error) {
	if s.rdb != nil {
		return script.Run(ctx, s.rdb, keys, args...).Int()
	}
	cmdArgs := make([]any, 0, 3+len(keys)+len(args))
	cmdArgs = append(cmdArgs, "EVAL", luaSrc, len(keys))
	for _, k := range keys {
		cmdArgs = append(cmdArgs, k)
	}
	cmdArgs = append(cmdArgs, args...)
	raw, err := s.upstash.do(ctx, cmdArgs...)
	if err != nil {
		return 0, err
	}
	var n int
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	if s.rdb != nil {
		b, err := s.rdb.Get(ctx, key).Bytes()
		if errors.Is(err, redis.Nil) {
			return nil, ErrRedisNotFound
		}
		return b, err
	}
	raw, err := s.upstash.do(ctx, "GET", key)
	if err != nil {
		return nil, err
	}
	if string(raw) == "null" {
		return nil, ErrRedisNotFound
	}
	var val string
	if err := json.Unmarshal(raw, &val); err != nil {
		return nil, err
	}
	return []byte(val), nil
}

func (s *Store) GetInt(ctx context.Context, key string) (int64, error) {
	b, err := s.Get(ctx, key)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(string(b), 10, 64)
}

func (s *Store) Set(ctx context.Context, key, val string, ttl time.Duration) error {
	if s.rdb != nil {
		return s.rdb.Set(ctx, key, val, ttl).Err()
	}
	ms := ttl.Milliseconds()
	if ms <= 0 {
		ms = 1000
	}
	_, err := s.upstash.do(ctx, "SET", key, val, "PX", ms)
	return err
}

func (s *Store) GetDel(ctx context.Context, key string) (string, error) {
	if s.rdb != nil {
		val, err := s.rdb.GetDel(ctx, key).Result()
		if errors.Is(err, redis.Nil) {
			return "", ErrRedisNotFound
		}
		return val, err
	}
	raw, err := s.upstash.do(ctx, "GETDEL", key)
	if err != nil {
		return "", err
	}
	if string(raw) == "null" {
		return "", ErrRedisNotFound
	}
	var val string
	if err := json.Unmarshal(raw, &val); err != nil {
		return "", err
	}
	return val, nil
}

func (s *Store) Del(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	if s.rdb != nil {
		return s.rdb.Del(ctx, keys...).Err()
	}
	args := make([]any, 0, 1+len(keys))
	args = append(args, "DEL")
	for _, k := range keys {
		args = append(args, k)
	}
	_, err := s.upstash.do(ctx, args...)
	return err
}
