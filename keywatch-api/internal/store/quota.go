package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrOrgSuspended  = errors.New("organization is suspended or inactive")
	ErrQuotaExceeded = errors.New("organization quota exceeded")
)

var allowedQuotaTables = map[string]bool{
	"key_rules":      true,
	"verifiers":      true,
	"alert_channels": true,
}

// CheckOrgQuota verifies that orgID is active and below its configured quota for table.
func CheckOrgQuota(ctx context.Context, db *pgxpool.Pool, orgID, table, quotaKey string, defaultMax int) error {
	if !allowedQuotaTables[table] {
		return fmt.Errorf("unsupported quota table %q", table)
	}

	var status string
	var rawQuotas []byte
	err := db.QueryRow(ctx, `SELECT status, quotas FROM orgs WHERE id = $1`, orgID).Scan(&status, &rawQuotas)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOrgSuspended
		}
		return err
	}
	if status != "active" {
		return ErrOrgSuspended
	}

	quotas := map[string]int{}
	_ = json.Unmarshal(rawQuotas, &quotas)
	limit := defaultMax
	if v, ok := quotas[quotaKey]; ok && v > 0 {
		limit = v
	}

	var current int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM `+table+` WHERE org_id = $1`, orgID).Scan(&current); err != nil {
		return err
	}
	if current >= limit {
		return fmt.Errorf("%w: %s limit (%d) reached", ErrQuotaExceeded, quotaKey, limit)
	}
	return nil
}
