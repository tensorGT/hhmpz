const API_BASE = import.meta.env.VITE_API_URL ?? "";

export class ApiError extends Error {
  status: number;
  retryAfter?: string;
  constructor(status: number, message: string, retryAfter?: string) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

export interface AuthResult {
  token: string;
  user_id: string;
  org_id: string;
  email: string;
  role: string;
  must_reset_password?: boolean;
}

export interface AuthClaims {
  user_id: string;
  org_id: string;
  email: string;
  role: string;
  read_only?: boolean;
  impersonated_by?: string;
}

export interface OrgProfile {
  id: string;
  name: string;
  status: string;
  plan: string;
  quotas: {
    max_rules?: number;
    max_verifiers?: number;
    max_channels?: number;
  };
  usage: {
    rules: number;
    verifiers: number;
    channels: number;
  };
}

export interface Announcement {
  id: string;
  level: "info" | "warning" | "critical";
  message: string;
  starts_at: string;
  ends_at?: string;
}

const TOKEN_KEY = "hhmpz_token";

export function getStoredToken(): string | null {
  return sessionStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null) {
  if (token) {
    sessionStorage.setItem(TOKEN_KEY, token);
  } else {
    sessionStorage.removeItem(TOKEN_KEY);
  }
}

let unauthorizedHandler: (() => void) | null = null;
export function setUnauthorizedHandler(fn: () => void) {
  unauthorizedHandler = fn;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const res = await fetch(`${API_BASE}${path}`, { ...init, headers });

  if (res.status === 401 && unauthorizedHandler && !path.startsWith("/api/v1/auth/login")) {
    setStoredToken(null);
    unauthorizedHandler();
  }

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let data: Record<string, unknown> = {};
  try {
    data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    // non-JSON fallback
  }

  if (!res.ok) {
    const msg = typeof data.error === "string" ? data.error : `Request failed (${res.status})`;
    const retryAfter = res.headers.get("Retry-After") ?? undefined;
    if (res.status === 429) {
      throw new ApiError(429, retryAfter ? `Too many attempts. Retry after ${retryAfter}s.` : msg, retryAfter);
    }
    throw new ApiError(res.status, msg, retryAfter);
  }

  return data as T;
}

export const api = {
  register: (org_name: string, email: string, password: string) =>
    request<AuthResult>("/api/v1/auth/register", {
      method: "POST",
      body: JSON.stringify({ org_name, email, password }),
    }),

  login: (email: string, password: string) =>
    request<AuthResult>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),

  changePassword: (current_password: string, new_password: string) =>
    request<{ password_changed: boolean }>("/api/v1/auth/change-password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    }),

  me: () => request<AuthClaims>("/api/v1/auth/me"),
  getOrg: () => request<OrgProfile>("/api/v1/org"),
  getAnnouncements: () => request<{ announcements: Announcement[] }>("/api/v1/status/announcements"),
};

export interface Finding {
  id: string;
  rule_id?: string;
  redacted_preview: string;
  source: string;
  repo_full_name: string;
  commit_sha: string;
  file_path: string;
  html_url: string;
  status: "pending" | "live" | "revoked" | "invalid" | "error";
  verified_at?: string;
  created_at: string;
}

export interface KeyRule {
  id: string;
  org_id: string;
  verifier_id?: string;
  name: string;
  prefix: string;
  regex_pattern: string;
  min_entropy: number;
  ignore_prefixes: string[];
  is_enabled: boolean;
  created_at: string;
}

export interface Verifier {
  id: string;
  org_id: string;
  name: string;
  domain: string;
  dns_txt_token: string;
  domain_verified: boolean;
  verified_at?: string;
  strategy: "partner_webhook" | "readonly_probe";
  endpoint_url: string;
  http_method: string;
  auth_header_name?: string;
  auth_prefix?: string;
  expected_status: number;
  is_active: boolean;
  created_at: string;
}

export interface CreateRuleInput {
  verifier_id?: string | null;
  name: string;
  prefix: string;
  regex_pattern: string;
  min_entropy: number;
  ignore_prefixes: string[];
}

export const orgApi = {
  listFindings: (status?: string) =>
    request<{ findings: Finding[] }>(`/api/v1/findings${status ? `?status=${encodeURIComponent(status)}` : ""}`),

  issueStreamTicket: () =>
    request<{ ticket: string; expires_in: number }>("/api/v1/findings/stream-ticket", { method: "POST" }),

  listRules: () => request<{ rules: KeyRule[] }>("/api/v1/rules"),

  createRule: (input: CreateRuleInput) =>
    request<KeyRule>("/api/v1/rules", { method: "POST", body: JSON.stringify(input) }),

  toggleRule: (id: string, is_enabled: boolean) =>
    request<KeyRule>(`/api/v1/rules/${id}/toggle`, { method: "PATCH", body: JSON.stringify({ is_enabled }) }),

  deleteRule: (id: string) => request<void>(`/api/v1/rules/${id}`, { method: "DELETE" }),

  testRule: (regex_pattern: string, prefix: string, sample: string) =>
    request<{ count: number; matches: string[] }>("/api/v1/rules/test", {
      method: "POST",
      body: JSON.stringify({ regex_pattern, prefix, sample }),
    }),

  listVerifiers: () => request<{ verifiers: Verifier[] }>("/api/v1/verifiers"),
};

export interface AlertChannel {
  id: string;
  org_id: string;
  channel_type: "webhook" | "slack";
  target: string;
  is_enabled: boolean;
  created_at: string;
}

export interface AuditEntry {
  id: string;
  org_id: string;
  user_id?: string;
  action: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface CreateVerifierInput {
  name: string;
  domain: string;
  strategy: "partner_webhook" | "readonly_probe";
  endpoint_url: string;
  http_method: string;
  auth_header_name?: string;
  auth_prefix?: string;
  expected_status: number;
  secret?: string;
}

export const phase4Api = {
  createVerifier: (input: CreateVerifierInput) =>
    request<Verifier>("/api/v1/verifiers", { method: "POST", body: JSON.stringify(input) }),

  verifyDNS: (id: string) =>
    request<Verifier>(`/api/v1/verifiers/${id}/verify-dns`, { method: "POST" }),

  deleteVerifier: (id: string) =>
    request<void>(`/api/v1/verifiers/${id}`, { method: "DELETE" }),

  listAlertChannels: () =>
    request<{ channels: AlertChannel[] }>("/api/v1/alerts/channels"),

  createAlertChannel: (channel_type: "webhook" | "slack", target: string, secret?: string) =>
    request<AlertChannel>("/api/v1/alerts/channels", {
      method: "POST",
      body: JSON.stringify({ channel_type, target, secret: secret || "" }),
    }),

  deleteAlertChannel: (id: string) =>
    request<void>(`/api/v1/alerts/channels/${id}`, { method: "DELETE" }),

  listAuditLogs: (params: { action?: string; user_id?: string; from?: string; to?: string }) => {
    const qs = new URLSearchParams();
    if (params.action) qs.set("action", params.action);
    if (params.user_id) qs.set("user_id", params.user_id);
    if (params.from) qs.set("from", params.from);
    if (params.to) qs.set("to", params.to);
    const q = qs.toString();
    return request<{ audit_logs: AuditEntry[] }>(`/api/v1/audit-logs${q ? `?${q}` : ""}`);
  },
};
