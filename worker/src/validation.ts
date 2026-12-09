import { isIP } from "node:net";
import type { AppReleasePlatform, RelayConfig } from "./types.js";

const NODE_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const UUID_RE =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const USERNAME_RE = /^[a-zA-Z0-9._@-]{2,64}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|([+-])(\d{2}):(\d{2}))$/;

export function parseReleasePlatform(raw: unknown = "macos"): AppReleasePlatform | null {
  const platform = typeof raw === "string" ? raw.trim().toLowerCase() : null;
  return platform === "macos" || platform === "windows" ? platform : null;
}

export function isValidUUID(s: string): boolean {
  return UUID_RE.test(s);
}

export function isValidUsername(s: string): boolean {
  return USERNAME_RE.test(s);
}

export function isValidEmail(s: string): boolean {
  if (!s || s.length > 254) {
    return false;
  }
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return false;
    }
  }
  return EMAIL_RE.test(s);
}

export function validateSlugId(id: string, label: string): string | null {
  if (!NODE_ID_RE.test(id) || id === "." || id === ".." || id.includes("..")) {
    return `${label}须为 1–64 位字母、数字、点、下划线或连字符，且不能包含 ..`;
  }
  return null;
}

export function validateNodeId(id: string): string | null {
  return validateSlugId(id, "节点 ID");
}

export function slugifyNodeId(name: string): string {
  const lower = name.trim().toLowerCase();
  let out = "";
  let lastDash = false;
  for (const ch of lower) {
    const code = ch.charCodeAt(0);
    const isAlphaNum =
      (code >= 97 && code <= 122) || (code >= 48 && code <= 57);
    if (isAlphaNum) {
      out += ch;
      lastDash = false;
    } else if (!lastDash && out.length > 0) {
      out += "-";
      lastDash = true;
    }
    if (out.length >= 48) {
      break;
    }
  }
  const slug = out.replace(/^-+|-+$/g, "");
  return slug || "node";
}

export function stripBom(raw: string): string {
  return raw.startsWith("\uFEFF") ? raw.slice(1) : raw;
}

export function validateWireGuardConfig(raw: string): string | null {
  if (raw.includes("\0")) {
    return "WireGuard 配置不能包含空字节";
  }
  const cleaned = stripBom(raw).replace(/\r\n/g, "\n");
  let hasInterface = false;
  let hasPeer = false;
  for (const line of cleaned.split("\n")) {
    const trimmed = line.trim().toLowerCase();
    if (trimmed === "[interface]") {
      hasInterface = true;
    } else if (trimmed === "[peer]") {
      hasPeer = true;
    }
  }
  if (!hasInterface || !hasPeer) {
    return "WireGuard 配置无效，必须包含 [Interface] 与 [Peer] 段落";
  }
  return null;
}

export function validateExtraProxiesYAML(
  raw: string
): { ok: true; effective: string[]; names: string[] } | { ok: false; error: string } {
  if (raw.includes("\0")) {
    return { ok: false, error: "附加协议 YAML 不能包含空字节" };
  }
  if (/[\u0085\u2028\u2029]/.test(raw)) {
    return { ok: false, error: "附加协议 YAML 不能包含非常规 Unicode 换行符" };
  }
  const cleaned = stripBom(raw).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const effective: string[] = [];
  for (const line of cleaned.split("\n")) {
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) {
      continue;
    }
    effective.push(line);
  }
  const firstLine = effective[0];
  if (!firstLine || !firstLine.startsWith("  - name:")) {
    return {
      ok: false,
      error:
        "节点附加协议配置格式无效，首行须以“  - name:”开头且所有有效行均须以两个空格缩进",
    };
  }
  for (const line of effective) {
    if (!line.startsWith("  ")) {
      return {
        ok: false,
        error:
          "节点附加协议配置格式无效，所有有效行均须以至少两个空格缩进以防顶层配置注入",
      };
    }
  }

  const names: string[] = [];
  const seen = new Set<string>();
  for (const line of effective) {
    if (!line.startsWith("  - name:")) {
      continue;
    }
    let val = line.slice("  - name:".length).trim();
    if (
      val.length >= 2 &&
      ((val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'")))
    ) {
      val = val.slice(1, -1);
    }
    val = val.trim();
    if (val && !seen.has(val)) {
      seen.add(val);
      names.push(val);
    }
  }
  if (names.length === 0) {
    return { ok: false, error: "节点附加协议配置缺少有效的代理名称" };
  }
  return { ok: true, effective, names };
}

function isDisallowedIP(raw: string): boolean {
  const version = isIP(raw);
  if (version === 4) {
    if (raw === "0.0.0.0") {
      return true;
    }
    const firstOctet = Number(raw.split(".")[0]);
    // 224.0.0.0/4 multicast
    if (firstOctet >= 224 && firstOctet <= 239) {
      return true;
    }
    return false;
  }
  if (version === 6) {
    const lower = raw.toLowerCase();
    if (lower === "::" || lower === "0:0:0:0:0:0:0:0") {
      return true;
    }
    if (lower.startsWith("ff")) {
      return true;
    }
    return false;
  }
  return false;
}

function validateRelayHost(raw: string): string | null {
  if (!raw || raw.length > 253 || raw.startsWith("-")) {
    return "SSH 中继主机地址无效";
  }
  const forbidden = " \t\"'\\/@%$,;()[]{}";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code >= 0x7f || forbidden.includes(raw[i]!)) {
      return "SSH 中继主机地址包含非法字符";
    }
  }
  if (isIP(raw) !== 0) {
    if (isDisallowedIP(raw)) {
      return "SSH 中继主机 IP 不允许为未指定地址或组播地址";
    }
    return null;
  }
  if (raw.includes(":") || raw.startsWith(".") || raw.endsWith(".")) {
    return "SSH 中继主机地址格式无效";
  }
  const labels = raw.split(".");
  for (const label of labels) {
    if (
      label.length === 0 ||
      label.length > 63 ||
      label.startsWith("-") ||
      label.endsWith("-")
    ) {
      return "SSH 中继主机域名无效";
    }
    if (!/^[0-9A-Za-z-]+$/.test(label)) {
      return "SSH 中继主机域名包含非法字符";
    }
  }
  return null;
}

function validateRelayUser(raw: string): string | null {
  if (
    !raw ||
    raw.length > 64 ||
    raw.startsWith("-") ||
    raw === "." ||
    raw === ".."
  ) {
    return "SSH 中继用户名无效";
  }
  if (!/^[0-9A-Za-z._-]+$/.test(raw)) {
    return "SSH 中继用户名包含非法字符";
  }
  return null;
}

function validateRelayFilePath(raw: string): string | null {
  if (
    !raw ||
    !raw.startsWith("/") ||
    raw.endsWith("/") ||
    raw.startsWith(" ") ||
    raw.endsWith(" ")
  ) {
    return "SSH 中继文件路径必须为绝对路径";
  }
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || "\"'\\$%".includes(raw[i]!)) {
      return "SSH 中继文件路径包含非法字符";
    }
  }
  for (const seg of raw.split("/")) {
    if (seg === "..") {
      return "SSH 中继文件路径不能包含 ..";
    }
  }
  return null;
}

export function validateRelayConfig(rc: RelayConfig | null | undefined): string | null {
  if (!rc) {
    return null;
  }
  const hostErr = validateRelayHost(rc.host);
  if (hostErr) {
    return hostErr;
  }
  const userErr = validateRelayUser(rc.user);
  if (userErr) {
    return userErr;
  }
  if (
    rc.port !== undefined &&
    (!Number.isInteger(rc.port) || rc.port < 1 || rc.port > 65535)
  ) {
    return "SSH 中继端口有效范围为 1–65535";
  }
  if (rc.identityFile !== undefined) {
    const err = validateRelayFilePath(rc.identityFile);
    if (err) {
      return err;
    }
  }
  if (rc.knownHostsFile !== undefined) {
    const err = validateRelayFilePath(rc.knownHostsFile);
    if (err) {
      return err;
    }
  }
  return null;
}

export function extractWGAddressIPv4(wgConfig: string): [number, number, number] | null {
  for (const line of wgConfig.replace(/\r\n/g, "\n").split("\n")) {
    const trimmed = line.trim();
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) {
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    if (key !== "address") {
      continue;
    }
    const val = trimmed.slice(eqIdx + 1);
    for (const part of val.split(",")) {
      const token = (part.trim().split("/")[0] ?? "").trim();
      if (isIP(token) === 4) {
        const octets = token.split(".").map((x) => Number(x));
        if (octets.length === 4) {
          return [octets[0]!, octets[1]!, octets[2]!];
        }
      }
    }
  }
  return null;
}

export function extractWGEndpoint(wgConfig: string): { host: string; port: number } {
  for (const line of wgConfig.replace(/\r\n/g, "\n").split("\n")) {
    const trimmed = line.trim();
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) {
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    if (key !== "endpoint") {
      continue;
    }
    const ep = trimmed.slice(eqIdx + 1).trim();
    if (ep.startsWith("[")) {
      const end = ep.indexOf("]");
      if (end > 1) {
        const host = ep.slice(1, end);
        let port = 0;
        if (end + 2 <= ep.length && ep[end + 1] === ":") {
          const p = Number(ep.slice(end + 2));
          if (Number.isInteger(p) && p >= 1 && p <= 65535) {
            port = p;
          }
        }
        return { host, port };
      }
    }
    const idx = ep.lastIndexOf(":");
    if (idx > 0) {
      const host = ep.slice(0, idx).trim();
      let port = 0;
      const p = Number(ep.slice(idx + 1).trim());
      if (Number.isInteger(p) && p >= 1 && p <= 65535) {
        port = p;
      }
      return { host, port };
    }
  }
  return { host: "", port: 0 };
}

export function normalizeProtocolName(raw: string): string {
  const t = raw.trim();
  if (!t) {
    return "";
  }
  switch (t.toLowerCase()) {
    case "wireguard":
    case "wg":
      return "WireGuard";
    case "hysteria2":
    case "hy2":
      return "Hysteria2";
    case "hysteria":
      return "Hysteria";
    case "vless":
      return "VLESS";
    case "vmess":
      return "VMess";
    case "ss":
    case "shadowsocks":
      return "Shadowsocks";
    case "ssr":
    case "shadowsocksr":
      return "SSR";
    case "trojan":
      return "Trojan";
    case "tuic":
      return "TUIC";
    case "socks5":
      return "SOCKS5";
    case "http":
      return "HTTP";
    case "snell":
      return "Snell";
    default:
      return t.charAt(0).toUpperCase() + t.slice(1);
  }
}

export function extractExtraProxyMeta(extraYAML: string): {
  host: string;
  port: number;
  exitIP: string;
  types: string[];
} {
  let host = "";
  let port = 0;
  let exitIP = "";
  const types: string[] = [];
  const seenTypes = new Set<string>();

  for (const line of extraYAML.replace(/\r\n/g, "\n").split("\n")) {
    let trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    if (trimmed.startsWith("- ")) {
      trimmed = trimmed.slice(2);
    }
    const colonIdx = trimmed.indexOf(":");
    if (colonIdx === -1) {
      continue;
    }
    const key = trimmed.slice(0, colonIdx).trim().toLowerCase();
    const val = trimmed
      .slice(colonIdx + 1)
      .trim()
      .replace(/^["']+|["']+$/g, "");

    if (key === "type") {
      const norm = normalizeProtocolName(val);
      if (norm && !seenTypes.has(norm)) {
        seenTypes.add(norm);
        types.push(norm);
      }
    } else if (key === "server") {
      if (!host && val) {
        host = val;
      }
      if (!exitIP && isIP(val) === 4) {
        exitIP = val;
      }
    } else if (key === "port" && port === 0) {
      const p = Number(val);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) {
        port = p;
      }
    }
  }
  return { host, port, exitIP, types };
}

export function inferProtocols(
  wgConfig: string,
  extraYAML: string | null,
  protocolType: string | null
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (p: string): void => {
    const norm = normalizeProtocolName(p);
    if (norm && !seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  };
  if (stripBom(wgConfig).trim() !== "") {
    add("WireGuard");
  }
  if (extraYAML && extraYAML.trim() !== "") {
    const meta = extractExtraProxyMeta(extraYAML);
    for (const t of meta.types) {
      add(t);
    }
  }
  if (out.length === 0 && protocolType) {
    add(protocolType);
  }
  return out;
}

export function cleanProtocols(items: readonly string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    const norm = normalizeProtocolName(item);
    if (norm && !seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  }
  return out;
}

export function normalizeRegionCode(code: string): string {
  const c = code.trim().toUpperCase();
  if (!c) {
    return "OTHER";
  }
  if (c === "UK") {
    return "GB";
  }
  return c;
}

export function dedupeStrings(items: readonly string[] | undefined): string[] {
  if (!items || items.length === 0) {
    return [];
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    const v = item.trim();
    if (v && !seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  }
  return out;
}

export function trimOptionalString(v: string | null | undefined): string | null {
  if (v === undefined || v === null) {
    return null;
  }
  const trimmed = v.trim();
  return trimmed === "" ? null : trimmed;
}

export function toDate(value: Date | string | null | undefined): Date | null {
  if (value === null || value === undefined) {
    return null;
  }
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value;
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

/**
 * Formats a Date as RFC3339 without fractional seconds (matching Go's time.RFC3339).
 */
export function formatRFC3339(value: Date | string): string {
  const d = value instanceof Date ? value : new Date(value);
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function formatRFC3339Nullable(
  value: Date | string | null | undefined
): string | null {
  const d = toDate(value);
  return d ? formatRFC3339(d) : null;
}

export function parseOptionalTime(
  raw: string | null | undefined
): { ok: true; value: Date | null } | { ok: false; error: string } {
  if (raw === undefined || raw === null) {
    return { ok: true, value: null };
  }
  const s = raw.trim();
  if (s === "") {
    return { ok: true, value: null };
  }
  const rfcMatch = RFC3339_RE.exec(s);
  if (rfcMatch) {
    const year = Number(rfcMatch[1]);
    const month = Number(rfcMatch[2]);
    const day = Number(rfcMatch[3]);
    const hour = Number(rfcMatch[4]);
    const minute = Number(rfcMatch[5]);
    const second = Number(rfcMatch[6]);
    const tzHour = rfcMatch[8] !== undefined ? Number(rfcMatch[8]) : 0;
    const tzMin = rfcMatch[9] !== undefined ? Number(rfcMatch[9]) : 0;
    const cal = new Date(Date.UTC(year, month - 1, day));
    if (
      cal.getUTCFullYear() === year &&
      cal.getUTCMonth() === month - 1 &&
      cal.getUTCDate() === day &&
      hour <= 23 &&
      minute <= 59 &&
      second <= 59 &&
      tzHour <= 23 &&
      tzMin <= 59
    ) {
      const d = new Date(s);
      if (!Number.isNaN(d.getTime())) {
        return { ok: true, value: d };
      }
    }
  }
  const m = DATE_ONLY_RE.exec(s);
  if (m) {
    const year = Number(m[1]);
    const month = Number(m[2]);
    const day = Number(m[3]);
    const endOfDayUtc = new Date(Date.UTC(year, month - 1, day, 23, 59, 59));
    if (
      endOfDayUtc.getUTCFullYear() === year &&
      endOfDayUtc.getUTCMonth() === month - 1 &&
      endOfDayUtc.getUTCDate() === day
    ) {
      return { ok: true, value: endOfDayUtc };
    }
  }
  return {
    ok: false,
    error: "过期时间格式无效，请使用 RFC3339 或 YYYY-MM-DD 格式",
  };
}

export function parseRelayJson(raw: unknown): RelayConfig | null {
  if (raw === null || raw === undefined) {
    return null;
  }
  let obj: unknown = raw;
  if (typeof raw === "string") {
    if (raw === "" || raw === "null") {
      return null;
    }
    try {
      obj = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
    return null;
  }
  const rec = obj as Record<string, unknown>;
  if (typeof rec["host"] !== "string" || typeof rec["user"] !== "string") {
    return null;
  }
  const result: RelayConfig = {
    host: rec["host"],
    user: rec["user"],
  };
  if (typeof rec["port"] === "number") {
    result.port = rec["port"];
  }
  if (typeof rec["identityFile"] === "string") {
    result.identityFile = rec["identityFile"];
  }
  if (typeof rec["knownHostsFile"] === "string") {
    result.knownHostsFile = rec["knownHostsFile"];
  }
  return result;
}

export function stripYamlInlineComment(raw: string): string {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && raw[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (!inSingle && !inDouble && ch === "#") {
      if (i === 0 || raw[i - 1] === " " || raw[i - 1] === "\t") {
        return raw.slice(0, i);
      }
    }
  }
  return raw;
}

export function splitTopLevelFlowItems(inner: string): string[] {
  const items: string[] = [];
  let start = 0;
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\" && inDouble) {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      if (inSingle && inner[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (inSingle || inDouble) continue;
    if (ch === "{" || ch === "[") {
      depth += 1;
    } else if (ch === "}" || ch === "]") {
      depth = Math.max(0, depth - 1);
    } else if (ch === "," && depth === 0) {
      items.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  items.push(inner.slice(start));
  return items;
}
