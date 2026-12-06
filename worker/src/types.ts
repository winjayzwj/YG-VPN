export interface AssetsFetcher {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface WorkerEnv {
  ASSETS?: AssetsFetcher;
  DATABASE_URL?: string;
  YG_TOKEN_SECRET?: string;
  JWT_SECRET?: string;
  YG_CORS_ORIGIN?: string;
  CORS_ORIGIN?: string;
  ADMIN_BOOTSTRAP_TOKEN?: string;
  ADMIN_BOOTSTRAP_USER?: string;
  ADMIN_BOOTSTRAP_EMAIL?: string;
  ADMIN_BOOTSTRAP_PASSWORD?: string;
  NODE_AGENT_URL?: string;
  NODE_AGENT_SECRET?: string;
}

export interface RelayConfig {
  host: string;
  user: string;
  port?: number;
  identityFile?: string;
  knownHostsFile?: string;
}

export interface AdminRow {
  id: string;
  username: string;
  email: string;
  role: string;
  status: "active" | "disabled";
  password_hash: string;
  failed_login_attempts: number;
  locked_until: Date | string | null;
  last_login_at: Date | string | null;
  created_at: Date | string;
  updated_at: Date | string;
}

export interface AdminCurrentUserView {
  id: string;
  username: string;
  email: string;
  role: string;
  isAdmin: true;
  accountType: "admin";
  status: "active" | "disabled";
  lastLoginAt: string | null;
}

export interface AdminView {
  id: string;
  username: string;
  email: string;
  role: string;
  status: "active" | "disabled";
  lastLoginAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AdminSessionRow {
  id: string;
  admin_id: string;
  token_hash: string;
  user_agent: string;
  ip_address: string;
  expires_at: Date | string;
  last_seen_at: Date | string;
  revoked_at: Date | string | null;
  created_at: Date | string;
}

export interface AdminSessionView {
  id: string;
  adminId: string;
  adminUsername: string;
  adminEmail: string;
  userAgent: string;
  ipAddress: string;
  expiresAt: string;
  lastSeenAt: string;
  createdAt: string;
  isCurrent: boolean;
}

export interface AppCacheRow {
  cache_key: string;
  namespace: string;
  payload: unknown;
  expires_at: Date | string;
  updated_at: Date | string;
}

export interface CacheNamespaceStat {
  namespace: string;
  total: number;
  active: number;
  expired: number;
}

export interface CacheStatsView {
  totalEntries: number;
  activeEntries: number;
  expiredEntries: number;
  activeAdminSessions: number;
  namespaces: CacheNamespaceStat[];
}

export interface NodeProbeCachePayload {
  nodeId: string;
  status: "online" | "maintenance" | "offline";
  latencyMs: number | null;
  exitIP: string;
  updatedAt: string;
}

export interface UserRow {
  id: string;
  username: string;
  email: string;
  role: string;
  is_admin: boolean;
  status: "active" | "disabled";
  password_hash: string;
  max_devices: number;
  expires_at: Date | string | null;
  sync_version: number;
  failed_login_attempts: number;
  locked_until: Date | string | null;
  created_at: Date | string;
  updated_at: Date | string;
}

export interface UserSummary {
  id: string;
  username: string;
  email: string;
  role: string;
  isAdmin: false;
  accountType: "user";
  status: "active" | "disabled";
  maxDevices: number;
  expiresAt: string | null;
  syncVersion: number;
}

export interface DeviceRow {
  id: string;
  user_id: string;
  device_fingerprint: string;
  device_name: string;
  os_version: string;
  tunnel_ip: string;
  wg_public_key: string;
  refresh_token_hash: string;
  last_seen_at: Date | string;
  revoked_at: Date | string | null;
  created_at: Date | string;
}

export interface DeviceView {
  id: string;
  deviceName: string;
  osVersion: string;
  tunnelIP: string;
  lastSeenAt: string;
  isCurrent: boolean;
}

export interface NodeRow {
  id: string;
  name: string;
  region_code: string;
  server_label: string;
  exit_ip: string;
  status: "online" | "maintenance" | "offline";
  latency_ms: number | null;
  protocols: string[] | null;
  wireguard_config: string;
  extra_proxies_yaml: string | null;
  protocol_type: string | null;
  endpoint_host: string | null;
  endpoint_port: number | null;
  relay_json: unknown;
  sort_order: number;
  created_at: Date | string;
  updated_at: Date | string;
}

export interface ClientNodeView {
  id: string;
  name: string;
  regionCode: string;
  serverLabel: string;
  exitIP: string;
  status: "online" | "maintenance" | "offline";
  latencyMs: number | null;
  protocols: string[];
  wireGuardConfig: string;
  extraProxiesYAML: string | null;
  protocolType: string | null;
  endpointHost: string | null;
  endpointPort: number | null;
  relay: RelayConfig | null;
  isDefault: boolean;
}

export interface AdminNodeView {
  id: string;
  name: string;
  regionCode: string;
  serverLabel: string;
  exitIP: string;
  status: "online" | "maintenance" | "offline";
  latencyMs: number | null;
  protocols: string[];
  hasWireGuard: boolean;
  hasExtraProxies: boolean;
  protocolType: string | null;
  endpointHost: string | null;
  endpointPort: number | null;
  relay: RelayConfig | null;
  sortOrder: number;
  assignedCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminAccountView {
  id: string;
  username: string;
  email: string;
  role: string;
  isAdmin: false;
  accountType: "user";
  status: "active" | "disabled";
  maxDevices: number;
  expiresAt: string | null;
  syncVersion: number;
  failedLoginAttempts: number;
  lockedUntil: string | null;
  createdAt: string;
  updatedAt: string;
  nodeIds: string[];
  defaultNodeId: string | null;
  devices: DeviceView[];
}

export type AuditActorType = "admin" | "user";

export interface AuditLogRow {
  id: number | string;
  actor_user_id: string | null;
  actor_type: string | null;
  actor_name: string;
  action: string;
  target_type: string;
  target_id: string;
  detail: unknown;
  created_at: Date | string;
}

export interface AuditLogView {
  id: number;
  actorType: AuditActorType;
  actorName: string;
  action: string;
  targetType: string;
  targetId: string;
  detail: Record<string, unknown>;
  createdAt: string;
}

export interface ApiErrorBody {
  code: string;
  message: string;
  remainingAttempts?: number;
}

export interface ApiErrorEnvelope {
  error: ApiErrorBody;
}
