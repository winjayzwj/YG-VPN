export interface AssetsFetcher {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface R2ReleaseObject {
  key: string;
  size: number;
  etag?: string;
  httpEtag?: string;
  checksums?: { sha256?: ArrayBuffer };
  httpMetadata?: {
    contentType?: string;
  };
  customMetadata?: Record<string, string>;
  body?: ReadableStream<Uint8Array> | null;
  range?: { offset?: number; length?: number; suffix?: number };
}

export interface R2ReleasePutOptions {
  onlyIf?: Headers;
  sha256?: string;
  httpMetadata?: {
    contentType?: string;
  };
  customMetadata?: Record<string, string>;
}

export interface R2ReleaseBucket {
  head(key: string): Promise<R2ReleaseObject | null>;
  get(key: string, options?: { range?: Headers }): Promise<R2ReleaseObject | null>;
  put(
    key: string,
    value:
      | ReadableStream<Uint8Array>
      | ArrayBuffer
      | ArrayBufferView
      | string
      | Blob
      | null,
    options?: R2ReleasePutOptions
  ): Promise<R2ReleaseObject | null>;
}

export interface WorkerEnv {
  ASSETS?: AssetsFetcher;
  RELEASES_BUCKET?: R2ReleaseBucket;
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
  GITHUB_REPO?: string;
  GITHUB_TOKEN?: string;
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

export interface NodeProbeResult {
  nodeId: string;
  ok: boolean;
  latencyMs: number | null;
  target: string | null;
  protocol: string | null;
  method: "tcp";
  error: string | null;
  probedAt: string;
}

export interface TrafficTotals {
  periodMonth: string;
  rxBytes: number;
  txBytes: number;
  totalBytes: number;
}

export type QuotaWarningLevel = "normal" | "warning" | "exceeded";

export interface NodeTrafficSummary extends TrafficTotals {
  monthlyQuotaBytes: number;
  usagePercent: number;
  warningLevel: QuotaWarningLevel;
}

export interface UserNodeTrafficBreakdown {
  nodeId: string;
  rxBytes: number;
  txBytes: number;
  totalBytes: number;
}

export interface TrafficUsageMonthlyRow {
  period_month: string;
  node_id: string;
  user_id: string;
  device_id: string;
  rx_bytes: number | string;
  tx_bytes: number | string;
  updated_at: Date | string;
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
  avatar_id: string;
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
  avatarId: string;
  monthlyTraffic?: TrafficTotals;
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
  monthlyTraffic?: TrafficTotals;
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
  monthly_quota_bytes: number | string;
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
  monthlyQuotaBytes: number;
  monthlyTraffic: NodeTrafficSummary;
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
  monthlyQuotaBytes: number;
  monthlyTraffic: NodeTrafficSummary;
  createdAt: string;
  updatedAt: string;
}

export interface AdminSystemSettingsView {
  defaultMaxDevices: number;
  minMaxDevices: number;
  maxMaxDevices: number;
  updatedBy: string;
  updatedAt: string | null;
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
  avatarId: string;
  monthlyTraffic: TrafficTotals;
  nodeTraffic: UserNodeTrafficBreakdown[];
  createdAt: string;
  updatedAt: string;
  nodeIds: string[];
  defaultNodeId: string | null;
  subscriptionIds: string[];
  devices: DeviceView[];
}

export type SubscriptionSourceType = "upload" | "paste" | "url";
export type SubscriptionStatus = "active" | "disabled";

export interface SubscriptionRow {
  id: string;
  name: string;
  source_type: SubscriptionSourceType;
  source_url: string | null;
  raw_yaml: string;
  proxy_count: number;
  group_count: number;
  rule_count: number;
  upload_bytes: number | string;
  download_bytes: number | string;
  total_bytes: number | string;
  expire_at: Date | string | null;
  status: SubscriptionStatus;
  is_default: boolean;
  last_fetched_at: Date | string | null;
  content_hash: string;
  created_at: Date | string;
  updated_at: Date | string;
}

export interface AdminSubscriptionView {
  id: string;
  name: string;
  sourceType: SubscriptionSourceType;
  sourceUrl: string | null;
  proxyCount: number;
  groupCount: number;
  ruleCount: number;
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  expireAt: string | null;
  status: SubscriptionStatus;
  isDefault: boolean;
  lastFetchedAt: string | null;
  contentHash: string;
  assignedUserIds: string[];
  assignedCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminSubscriptionDetailView extends AdminSubscriptionView {
  rawYaml: string;
}

export interface SubscriptionProxyNodeView {
  index: number;
  name: string;
  type: string;
  protocol: string;
  server: string;
  port: number | null;
  target: string | null;
  udpOnly: boolean;
  probeable: boolean;
  skipReason: string | null;
}

export interface SubscriptionProxyProbeResult {
  index: number;
  name: string;
  ok: boolean;
  skipped: boolean;
  latencyMs: number | null;
  target: string | null;
  protocol: string;
  method: "tcp";
  error: string | null;
  probedAt: string;
}

export interface ClientSubscriptionView {
  id: string;
  name: string;
  rawYaml: string;
  contentHash: string;
  proxyCount: number;
  groupCount: number;
  ruleCount: number;
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  expireAt: string | null;
  updatedAt: string;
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

export type AppReleasePlatform = "macos" | "windows";

export interface AppReleaseRow {
  id: string;
  platform: AppReleasePlatform;
  version: string;
  build: number | string;
  download_url: string;
  sha256: string;
  release_notes: string;
  force_update: boolean;
  is_active: boolean;
  published_by: string;
  published_at: Date | string;
  updated_at: Date | string;
}

export interface AppReleaseView {
  id: string;
  platform: AppReleasePlatform;
  version: string;
  build: number;
  downloadUrl: string;
  sha256: string;
  releaseNotes: string;
  forceUpdate: boolean;
  isActive: boolean;
  publishedBy: string;
  publishedAt: string;
  updatedAt: string;
}

export interface ApiErrorBody {
  code: string;
  message: string;
  remainingAttempts?: number;
}

export interface ApiErrorEnvelope {
  error: ApiErrorBody;
}
