export type HostValidationResult =
  | { ok: true; kind: "ipv4" | "ipv6" | "domain"; host: string }
  | {
      ok: false;
      reason: "empty" | "invalid" | "private_domain" | "private_ipv4" | "private_ipv6";
    };

export type PublicHttpUrlValidationResult =
  | { ok: true; url: URL }
  | { ok: false; error: string };

export function stripHostBrackets(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length > 2) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

export function parseIPv4Octets(
  host: string
): [number, number, number, number] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) {
    return null;
  }
  const parts = [m[1]!, m[2]!, m[3]!, m[4]!];
  // Reject leading-zero octal forms like 012.0.0.1 or 172.032.0.1.
  if (parts.some((p) => p.length > 1 && p.startsWith("0"))) {
    return null;
  }
  const octets: [number, number, number, number] = [
    Number(parts[0]),
    Number(parts[1]),
    Number(parts[2]),
    Number(parts[3]),
  ];
  if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    return null;
  }
  return octets;
}

export function isBlockedIPv4Octets(
  a: number,
  b: number,
  c: number,
  d: number
): boolean {
  if (
    !Number.isInteger(a) ||
    !Number.isInteger(b) ||
    !Number.isInteger(c) ||
    !Number.isInteger(d) ||
    a < 0 ||
    a > 255 ||
    b < 0 ||
    b > 255 ||
    c < 0 ||
    c > 255 ||
    d < 0 ||
    d > 255
  ) {
    return true;
  }
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 RFC 2544 / Fake-IP
  if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved
  return false;
}

export function parseIPv6Groups(rawHost: string): number[] | null {
  let host = stripHostBrackets(rawHost).toLowerCase();
  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }
  if (!host.includes(":")) {
    return null;
  }

  // Handle embedded IPv4 tail (e.g., ::ffff:127.0.0.1, ::ffff:0:127.0.0.1, 64:ff9b::127.0.0.1)
  const lastColon = host.lastIndexOf(":");
  const tail = host.slice(lastColon + 1);
  if (tail.includes(".")) {
    const octets = parseIPv4Octets(tail);
    if (!octets) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    host = `${host.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = host.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSegment = (seg: string): number[] | null => {
    if (seg === "") {
      return [];
    }
    const parts = seg.split(":");
    const out: number[] = [];
    for (const p of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(p)) {
        return null;
      }
      out.push(Number.parseInt(p, 16));
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSegment(doubleColonParts[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSegment(doubleColonParts[0]!);
  const right = parseSegment(doubleColonParts[1]!);
  if (!left || !right || left.length + right.length >= 8) {
    return null;
  }
  const missing = 8 - left.length - right.length;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isBlockedIPv6Groups(groups: readonly number[]): boolean {
  if (groups.length !== 8) {
    return true;
  }

  const g0 = groups[0]!;
  const g1 = groups[1]!;
  const g2 = groups[2]!;
  const g3 = groups[3]!;
  const g4 = groups[4]!;
  const g5 = groups[5]!;

  // ::/96 — unspecified (::), loopback (::1), and deprecated IPv4-compatible (::a.b.c.d)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return true;
  }

  // ::ffff:0:0/96 — IPv4-mapped IPv6 (::ffff:a.b.c.d)
  if (
    g0 === 0 &&
    g1 === 0 &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0 &&
    g5 === 0xffff
  ) {
    return true;
  }

  // ::ffff:0:0:0/96 — RFC 2765 SIIT IPv4-translated IPv6 (::ffff:0:a.b.c.d)
  if (
    g0 === 0 &&
    g1 === 0 &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0xffff &&
    g5 === 0
  ) {
    return true;
  }

  // 64:ff9b::/96 — RFC 6052 Well-Known NAT64 prefix
  if (
    g0 === 0x0064 &&
    g1 === 0xff9b &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0 &&
    g5 === 0
  ) {
    return true;
  }

  // 64:ff9b:1::/48 — RFC 8215 Local-Use NAT64 prefix
  if (g0 === 0x0064 && g1 === 0xff9b && g2 === 0x0001) {
    return true;
  }

  // 100::/64 — RFC 6666 Discard-Only address block
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) {
    return true;
  }

  // 2001::/32 — Teredo IPv4-in-IPv6 tunneling
  if (g0 === 0x2001 && g1 === 0) {
    return true;
  }

  // 2002::/16 — 6to4 IPv4-embedded transition prefix
  if (g0 === 0x2002) {
    return true;
  }

  // fc00::/7 — Unique Local Address (fc00::..fdff::)
  if ((g0 & 0xfe00) === 0xfc00) {
    return true;
  }

  // fe80::/10 — Link-Local (fe80::..febf::)
  if ((g0 & 0xffc0) === 0xfe80) {
    return true;
  }

  // fec0::/10 — Deprecated Site-Local (fec0::..feff::)
  if ((g0 & 0xffc0) === 0xfec0) {
    return true;
  }

  // ff00::/8 — Multicast
  if ((g0 & 0xff00) === 0xff00) {
    return true;
  }

  return false;
}

export function isIPv6Literal(rawHost: string): boolean {
  return parseIPv6Groups(rawHost) !== null;
}

/**
 * Validates that a hostname or IP literal resolves to a public Internet target
 * rather than loopback, RFC 1918/CGNAT/link-local, IPv6 transition/reserved prefixes,
 * single-label intranet names, or reserved local DNS suffixes.
 */
export function validatePublicHost(rawHost: string): HostValidationResult {
  const unbracketed = stripHostBrackets(rawHost);
  if (!unbracketed || unbracketed.length > 253) {
    return { ok: false, reason: unbracketed ? "invalid" : "empty" };
  }
  if (/[\s"'\\/@$,;()[\]{}]/.test(unbracketed)) {
    return { ok: false, reason: "invalid" };
  }

  const lower = unbracketed.toLowerCase();
  const clean = lower.endsWith(".") ? lower.slice(0, -1) : lower;
  if (!clean) {
    return { ok: false, reason: "empty" };
  }

  const v4 = parseIPv4Octets(clean);
  if (v4) {
    if (isBlockedIPv4Octets(v4[0], v4[1], v4[2], v4[3])) {
      return { ok: false, reason: "private_ipv4" };
    }
    return { ok: true, kind: "ipv4", host: clean };
  }

  const v6 = parseIPv6Groups(clean);
  if (v6) {
    if (isBlockedIPv6Groups(v6)) {
      return { ok: false, reason: "private_ipv6" };
    }
    return { ok: true, kind: "ipv6", host: clean };
  }

  // Reject malformed IPv6 / zone-scoped / pure numeric or hex hosts
  if (
    clean.includes(":") ||
    clean.includes("%") ||
    /^\d+$/.test(clean) ||
    /^0x[0-9a-f]+$/i.test(clean)
  ) {
    return { ok: false, reason: "invalid" };
  }

  if (
    clean === "localhost" ||
    clean.endsWith(".localhost") ||
    clean === "local" ||
    clean.endsWith(".local") ||
    clean === "ip6-localhost" ||
    clean === "ip6-loopback" ||
    clean === "metadata.google.internal" ||
    clean.endsWith(".internal") ||
    clean === "home.arpa" ||
    clean.endsWith(".home.arpa")
  ) {
    return { ok: false, reason: "private_domain" };
  }

  // Reject single-label hostnames (e.g., http://metadata/, http://intranet/)
  if (!clean.includes(".")) {
    return { ok: false, reason: "private_domain" };
  }

  const labels = clean.split(".");
  for (const label of labels) {
    if (
      label.length === 0 ||
      label.length > 63 ||
      label.startsWith("-") ||
      label.endsWith("-") ||
      !/^[a-z0-9-]+$/.test(label)
    ) {
      return { ok: false, reason: "invalid" };
    }
  }
  // Reject all-numeric or hex-literal TLDs (prevents non-canonical IPv4 forms like 127.1, 0177.0.0.1, 127.0.0.0x1)
  const lastLabel = labels[labels.length - 1]!;
  if (/^\d+$/.test(lastLabel) || /^0x[0-9a-f]+$/i.test(lastLabel)) {
    return { ok: false, reason: "invalid" };
  }

  return { ok: true, kind: "domain", host: clean };
}

export function isPublicHost(rawHost: string): boolean {
  return validatePublicHost(rawHost).ok;
}

/**
 * Validates a remote HTTP/HTTPS URL against SSRF targets.
 */
export function validatePublicHttpUrl(
  rawUrl: string
): PublicHttpUrlValidationResult {
  const trimmed = (rawUrl ?? "").trim();
  if (!trimmed || trimmed.length > 2048) {
    return { ok: false, error: "请输入有效的远程订阅 URL（长度不超过 2048 字符）" };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "远程订阅 URL 格式无效" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, error: "订阅 URL 仅支持 http:// 或 https:// 协议" };
  }

  const hostRes = validatePublicHost(parsed.hostname);
  if (!hostRes.ok) {
    switch (hostRes.reason) {
      case "empty":
        return { ok: false, error: "远程订阅 URL 缺少主机名" };
      case "private_domain":
        return { ok: false, error: "出于安全限制，不允许访问本机、单标签或内网域名" };
      case "private_ipv4":
        return { ok: false, error: "出于安全限制，不允许访问回环、私网或链路本地 IP 地址" };
      case "private_ipv6":
        return { ok: false, error: "出于安全限制，不允许访问回环、私网、过渡或保留 IPv6 地址" };
      case "invalid":
        return { ok: false, error: "远程订阅 URL 主机地址格式无效" };
    }
  }

  return { ok: true, url: parsed };
}
