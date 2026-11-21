const API_BASE = import.meta.env.VITE_API_URL ?? "";

export type AdminRole = "super_admin" | "security_ops" | "support_agent";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export interface AdminClaims {
  admin_id: string;
  email: string;
  role: AdminRole;
  is_admin: boolean;
}

export interface AdminLoginResult {
  token: string;
  admin_id: string;
  email: string;
  role: AdminRole;
}

export interface SystemStats {
  total_orgs: number;
  total_rules: number;
  active_verifiers: number;
  total_findings: number;
  live_leaks: number;
  pending_outbox: number;
}

export interface PipelineHealth {
  poller?: {
    token_count: number;
    task_queue_len: number;
    task_queue_cap: number;
    poll_interval_secs: number;
    current_pace_ms: number;
    last_poll_at?: string;
    last_poll_status: number;
    events_polls: number;
    events_304_hits: number;
    push_events_seen: number;
    commits_queued: number;
    commits_dropped: number;
    commits_fetched: number;
    commit_errors: number;
    gist_polls: number;
    gists_fetched: number;
    code_search_polls: number;
    code_search_hits: number;
    rate_limit_remaining: number;
    rate_limit_limit: number;
    rate_limit_reset_at?: string;
    recent_commits: Array<{
      repo: string;
      sha: string;
      files: number;
      scanned_at: string;
    }>;
  };
  scanner?: {
    active_rules: number;
    verify_queue_len: number;
    verify_queue_cap: number;
    patches_scanned: number;
    matches_found: number;
    unclaimed_found: number;
  };
  verifier_circuits?: Array<{
    verifier_id: string;
    failures: number;
    open_until?: string;
    is_open: boolean;
  }>;
}

export interface OrgSummary {
  id: string;
  name: string;
  status: "active" | "suspended" | "pending_delete";
  plan: "free" | "pro" | "enterprise";
  quotas: Record<string, number>;
  suspended_reason?: string;
  rule_count: number;
  finding_count: number;
  live_leak_count: number;
  created_at: string;
}

export interface OrgDetail extends OrgSummary {
  members: Array<{
    id: string;
    email: string;
    role: string;
    must_reset_password: boolean;
    created_at: string;
  }>;
}

export interface OutboxEntry {
  id: string;
  finding_id: string;
  status: string;
  attempts: number;
  next_run_at: string;
  last_error?: string;
  created_at: string;
}

export interface OrgActivity {
  audit_logs: Array<{
    id: string;
    org_id?: string;
    user_id?: string;
    action: string;
    ip_address?: string;
    user_agent?: string;
    request_id?: string;
    metadata: Record<string, unknown>;
    created_at: string;
  }>;
  failed_outbox: OutboxEntry[];
}

const ADMIN_TOKEN_KEY = "hhmpz_admin_token";

export function getAdminToken(): string | null {
  return sessionStorage.getItem(ADMIN_TOKEN_KEY);
}

export function setAdminToken(token: string | null) {
  if (token) {
    sessionStorage.setItem(ADMIN_TOKEN_KEY, token);
  } else {
    sessionStorage.removeItem(ADMIN_TOKEN_KEY);
  }
}

let unauthorizedHandler: (() => void) | null = null;
export function setAdminUnauthorizedHandler(fn: () => void) {
  unauthorizedHandler = fn;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getAdminToken();
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });

  if (res.status === 401 && unauthorizedHandler && path !== "/api/v1/admin/login") {
    setAdminToken(null);
    unauthorizedHandler();
  }

  if (res.status === 204) return undefined as T;

  const text = await res.text();
  let data: Record<string, unknown> = {};
  try {
    data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    // non-json
  }

  if (!res.ok) {
    const msg = typeof data.error === "string" ? data.error : `Request failed (${res.status})`;
    if (res.status === 429) {
      const retry = res.headers.get("Retry-After");
      throw new ApiError(429, retry ? `Rate limited. Retry after ${retry}s.` : msg);
    }
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

export const adminApi = {
  login: (email: string, password: string, totp_code: string) =>
    request<AdminLoginResult>("/api/v1/admin/login", {
      method: "POST",
      body: JSON.stringify({ email, password, totp_code }),
    }),

  me: () => request<AdminClaims>("/api/v1/admin/me"),
  stats: () => request<SystemStats>("/api/v1/admin/stats"),
  pipelineHealth: () => request<PipelineHealth>("/api/v1/admin/pipeline/health"),

  listOrgs: (params: { q?: string; status?: string; plan?: string }) => {
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.status) qs.set("status", params.status);
    if (params.plan) qs.set("plan", params.plan);
    const s = qs.toString();
    return request<{ orgs: OrgSummary[] }>(`/api/v1/admin/orgs${s ? `?${s}` : ""}`);
  },

  getOrg: (id: string) => request<OrgDetail>(`/api/v1/admin/orgs/${id}`),

  updateOrgStatus: (id: string, status: string, reason: string, ticket_id: string) =>
    request<{ id: string; status: string }>(`/api/v1/admin/orgs/${id}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status, reason, ticket_id }),
    }),

  updateOrgQuotas: (id: string, plan: string, quotas: Record<string, number>, reason: string, ticket_id: string) =>
    request<{ id: string; plan: string; quotas: Record<string, number> }>(`/api/v1/admin/orgs/${id}/quotas`, {
      method: "PATCH",
      body: JSON.stringify({ plan, quotas, reason, ticket_id }),
    }),

  orgActivity: (id: string, params: { user_id?: string; action?: string; from?: string; to?: string }) => {
    const qs = new URLSearchParams();
    if (params.user_id) qs.set("user_id", params.user_id);
    if (params.action) qs.set("action", params.action);
    if (params.from) qs.set("from", params.from);
    if (params.to) qs.set("to", params.to);
    const s = qs.toString();
    return request<OrgActivity>(`/api/v1/admin/orgs/${id}/activity${s ? `?${s}` : ""}`);
  },

  retryOutbox: (outboxId: string, reason = "", ticketId = "") => {
    const qs = new URLSearchParams();
    if (reason) qs.set("reason", reason);
    if (ticketId) qs.set("ticket_id", ticketId);
    const s = qs.toString();
    return request<{ id: string; status: string }>(`/api/v1/admin/outbox/${outboxId}/retry${s ? `?${s}` : ""}`, {
      method: "POST",
    });
  },

  requeueErrorFindings: (orgId: string, reason = "", ticketId = "") => {
    const qs = new URLSearchParams();
    if (reason) qs.set("reason", reason);
    if (ticketId) qs.set("ticket_id", ticketId);
    const s = qs.toString();
    return request<{ org_id: string; requeued: number }>(
      `/api/v1/admin/orgs/${orgId}/findings/requeue-errors${s ? `?${s}` : ""}`,
      { method: "POST" },
    );
  },
};

export interface UserSearchHit {
  user_id: string;
  email: string;
  role: string;
  org_id: string;
  org_name: string;
  org_status: string;
  must_reset_password: boolean;
  created_at: string;
}

export interface DNSDiagnostic {
  domain: string;
  expected_token: string;
  found_records: string[];
  matched: boolean;
  error?: string;
}

export interface LoginAttempt {
  id: string;
  account_type: string;
  email: string;
  ip_address: string;
  user_agent: string;
  success: boolean;
  failure_reason?: string;
  request_id?: string;
  created_at: string;
}

export interface SecurityEvent {
  id: string;
  ip_address: string;
  method: string;
  path: string;
  user_agent: string;
  status_code: number;
  threat_score: number;
  is_blocked: boolean;
  reason: string;
  incident_id?: string;
  created_at: string;
}

export interface BlockedIP {
  ip_address: string;
  reason: string;
  incident_id: string;
  threat_score: number;
  blocked_until: string;
  created_at: string;
}

export interface BlockedDomain {
  domain: string;
  reason: string;
  blocked_by: string;
  created_at: string;
}

export interface FeatureFlag {
  key: string;
  description: string;
  enabled_globally: boolean;
  org_overrides: Record<string, boolean>;
  updated_at: string;
}

export interface Announcement {
  id: string;
  level: "info" | "warning" | "critical";
  message: string;
  is_active: boolean;
  starts_at: string;
  ends_at?: string;
  created_at: string;
}

export interface AdminUser {
  id: string;
  email: string;
  role: AdminRole;
  is_active: boolean;
  has_totp: boolean;
  last_login_at?: string;
  created_at: string;
}

export interface AdminAuditEntry {
  id: string;
  admin_id?: string;
  admin_email: string;
  action: string;
  target_type: string;
  target_id: string;
  org_id?: string;
  reason: string;
  ticket_id: string;
  ip_address: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export const adminMoreApi = {
  // Phase 3: Support & Diagnostics
  searchUsers: (q: string) =>
    request<{ users: UserSearchHit[] }>(`/api/v1/admin/users/search?q=${encodeURIComponent(q)}`),

  userActivity: (userId: string, from?: string, to?: string) => {
    const qs = new URLSearchParams();
    if (from) qs.set("from", from);
    if (to) qs.set("to", to);
    const s = qs.toString();
    return request<{ user_id: string; audit_logs: OrgActivity["audit_logs"] }>(
      `/api/v1/admin/users/${userId}/activity${s ? `?${s}` : ""}`,
    );
  },

  forcePasswordReset: (orgId: string, userId: string, reason: string, ticket_id: string) =>
    request<{ user_id: string; must_reset_password: boolean }>(
      `/api/v1/admin/orgs/${orgId}/users/${userId}/force-password-reset`,
      { method: "POST", body: JSON.stringify({ reason, ticket_id }) },
    ),

  diagnoseDNS: (domain: string, expected_token: string) =>
    request<DNSDiagnostic>("/api/v1/admin/diagnostics/dns-lookup", {
      method: "POST",
      body: JSON.stringify({ domain, expected_token }),
    }),

  impersonate: (org_id: string, user_id: string, reason: string, ticket_id: string) =>
    request<{ token: string; read_only: boolean; expires_in: number }>("/api/v1/admin/impersonate", {
      method: "POST",
      body: JSON.stringify({ org_id, user_id, reason, ticket_id }),
    }),

  // Phase 4: Security Ops & Governance
  listLoginAttempts: (params: { email?: string; ip?: string; account_type?: string; success?: string; from?: string; to?: string }) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v) qs.set(k, v);
    });
    const s = qs.toString();
    return request<{ login_attempts: LoginAttempt[] }>(`/api/v1/admin/security/login-attempts${s ? `?${s}` : ""}`);
  },

  listSecurityEvents: (params: { blocked?: boolean; ip?: string; incident_id?: string; path?: string; min_score?: string; from?: string; to?: string }) => {
    const qs = new URLSearchParams();
    if (params.blocked) qs.set("blocked", "true");
    if (params.ip) qs.set("ip", params.ip);
    if (params.incident_id) qs.set("incident_id", params.incident_id);
    if (params.path) qs.set("path", params.path);
    if (params.min_score) qs.set("min_score", params.min_score);
    if (params.from) qs.set("from", params.from);
    if (params.to) qs.set("to", params.to);
    const s = qs.toString();
    return request<{ events: SecurityEvent[] }>(`/api/v1/admin/security/events${s ? `?${s}` : ""}`);
  },

  listBlockedIPs: () => request<{ blocked_ips: BlockedIP[] }>("/api/v1/admin/security/blocked-ips"),

  banIP: (ip: string, reason: string, ticket_id: string, duration_minutes: number) =>
    request<{ ip: string; incident_id: string }>("/api/v1/admin/security/blocked-ips", {
      method: "POST",
      body: JSON.stringify({ ip, reason, ticket_id, duration_minutes }),
    }),

  unbanIP: (ip: string, reason = "", ticketId = "") => {
    const qs = new URLSearchParams();
    if (reason) qs.set("reason", reason);
    if (ticketId) qs.set("ticket_id", ticketId);
    const s = qs.toString();
    return request<{ unbanned: string }>(`/api/v1/admin/security/blocked-ips/${encodeURIComponent(ip)}${s ? `?${s}` : ""}`, {
      method: "DELETE",
    });
  },

  listBlockedDomains: () => request<{ blocked_domains: BlockedDomain[] }>("/api/v1/admin/security/blocked-domains"),

  addBlockedDomain: (domain: string, reason: string, ticket_id: string) =>
    request<BlockedDomain>("/api/v1/admin/security/blocked-domains", {
      method: "POST",
      body: JSON.stringify({ domain, reason, ticket_id }),
    }),

  deleteBlockedDomain: (domain: string) =>
    request<void>(`/api/v1/admin/security/blocked-domains/${encodeURIComponent(domain)}`, { method: "DELETE" }),

  toggleRule: (ruleId: string, is_enabled: boolean, reason: string, ticket_id: string) =>
    request<{ id: string; is_enabled: boolean }>(`/api/v1/admin/rules/${ruleId}/toggle`, {
      method: "PATCH",
      body: JSON.stringify({ is_enabled, reason, ticket_id }),
    }),

  toggleVerifier: (verifierId: string, is_active: boolean, reason: string, ticket_id: string) =>
    request<{ id: string; is_active: boolean }>(`/api/v1/admin/verifiers/${verifierId}/toggle`, {
      method: "PATCH",
      body: JSON.stringify({ is_active, reason, ticket_id }),
    }),

  revokeVerifierDNS: (verifierId: string, reason: string, ticket_id: string) =>
    request<{ id: string; domain_verified: boolean; is_active: boolean }>(`/api/v1/admin/verifiers/${verifierId}/revoke-dns`, {
      method: "POST",
      body: JSON.stringify({ reason, ticket_id }),
    }),

  // Phase 5: Feature Flags, Announcements, Admin Team & Audit
  listFeatureFlags: () => request<{ feature_flags: FeatureFlag[] }>("/api/v1/admin/feature-flags"),

  upsertFeatureFlag: (key: string, description: string, enabled_globally: boolean, org_overrides: Record<string, boolean>) =>
    request<FeatureFlag>("/api/v1/admin/feature-flags", {
      method: "PUT",
      body: JSON.stringify({ key, description, enabled_globally, org_overrides }),
    }),

  listAnnouncements: () => request<{ announcements: Announcement[] }>("/api/v1/admin/announcements"),

  createAnnouncement: (level: "info" | "warning" | "critical", message: string, ends_at?: string) =>
    request<Announcement>("/api/v1/admin/announcements", {
      method: "POST",
      body: JSON.stringify({ level, message, ends_at: ends_at || null }),
    }),

  deleteAnnouncement: (id: string) =>
    request<void>(`/api/v1/admin/announcements/${id}`, { method: "DELETE" }),

  listAdminUsers: () => request<{ users: AdminUser[] }>("/api/v1/admin/users"),

  createAdminUser: (email: string, password: string, role: AdminRole, totp_secret: string) =>
    request<AdminUser>("/api/v1/admin/users", {
      method: "POST",
      body: JSON.stringify({ email, password, role, totp_secret }),
    }),

  updateAdminUser: (id: string, patch: { role?: AdminRole; is_active?: boolean }) =>
    request<AdminUser>(`/api/v1/admin/users/${id}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),

  listAdminAuditLogs: (params: { admin_id?: string; org_id?: string; action?: string }) => {
    const qs = new URLSearchParams();
    if (params.admin_id) qs.set("admin_id", params.admin_id);
    if (params.org_id) qs.set("org_id", params.org_id);
    if (params.action) qs.set("action", params.action);
    const s = qs.toString();
    return request<{ audit_logs: AdminAuditEntry[] }>(`/api/v1/admin/audit-logs${s ? `?${s}` : ""}`);
  },
};

export interface UnclaimedFinding {
  id: string;
  prefix: string;
  redacted_preview: string;
  entropy: number;
  repo_full_name: string;
  commit_sha: string;
  file_path: string;
  html_url: string;
  author_email: string;
  author_name: string;
  created_at: string;
}

export const unclaimedApi = {
  list: () => request<{ unclaimed_findings: UnclaimedFinding[] }>("/api/v1/admin/unclaimed-findings"),
};
