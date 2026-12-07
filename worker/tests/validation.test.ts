import { describe, expect, it } from "vitest";
import {
  DEFAULT_NODE_MONTHLY_QUOTA_BYTES,
  VALID_AVATAR_ID_RE,
  currentPeriodMonth,
  isValidAvatarId,
  makeNodeTrafficSummary,
} from "../src/db.js";
import {
  extractWGAddressIPv4,
  extractWGEndpoint,
  inferProtocols,
  parseOptionalTime,
  slugifyNodeId,
  validateExtraProxiesYAML,
  validateNodeId,
  validateRelayConfig,
  validateWireGuardConfig,
} from "../src/validation.js";

describe("validation parity with Go control plane", () => {
  it("validates WireGuard configs and extracts endpoint & IPv4 subnet", () => {
    const wg = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.66.66.2/32, fd00::2/128
[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = [2600:3c18::2000:c6ff:fe03:d12c]:51820
AllowedIPs = 0.0.0.0/0`;

    expect(validateWireGuardConfig(wg)).toBeNull();
    expect(validateWireGuardConfig("[Interface]\nPrivateKey = x")).not.toBeNull();
    expect(extractWGAddressIPv4(wg)).toEqual([10, 66, 66]);
    expect(extractWGEndpoint(wg)).toEqual({
      host: "2600:3c18::2000:c6ff:fe03:d12c",
      port: 51820,
    });
  });

  it("enforces anti-injection contract for extraProxiesYAML", () => {
    const validYaml = `  - name: "Tokyo Hy2"
    type: hysteria2
    server: 172.237.6.124
    port: 443`;
    const okRes = validateExtraProxiesYAML(validYaml);
    expect(okRes.ok).toBe(true);
    if (okRes.ok) {
      expect(okRes.names).toEqual(["Tokyo Hy2"]);
    }

    // Top-level YAML key injection must be rejected
    const injected = `  - name: Good\n    type: vless\nexternal-controller: 0.0.0.0:9090`;
    expect(validateExtraProxiesYAML(injected).ok).toBe(false);

    // Unicode line separator must be rejected
    expect(validateExtraProxiesYAML("  - name: A\u2028    type: vless").ok).toBe(false);
  });

  it("validates SSH relay config against option/path injection", () => {
    expect(
      validateRelayConfig({
        host: "172.237.6.124",
        user: "ygwgrelay",
        port: 22,
        identityFile: "/Users/me/.ssh/id_ed25519",
      })
    ).toBeNull();

    expect(
      validateRelayConfig({
        host: "-oProxyCommand=evil",
        user: "ygwgrelay",
      })
    ).not.toBeNull();

    expect(
      validateRelayConfig({
        host: "172.237.6.124",
        user: "ygwgrelay",
        identityFile: "/Users/me/../etc/passwd",
      })
    ).not.toBeNull();
  });

  it("validates node IDs, protocol inference, and optional expiry dates", () => {
    expect(validateNodeId("tokyo3-001")).toBeNull();
    expect(validateNodeId("../escape")).not.toBeNull();
    expect(slugifyNodeId("Japan 01 Tokyo")).toBe("japan-01-tokyo");

    expect(
      inferProtocols(
        "[Interface]\n[Peer]",
        "  - name: H2\n    type: hy2\n    server: 1.2.3.4\n    port: 443",
        null
      )
    ).toEqual(["WireGuard", "Hysteria2"]);

    const dateOnly = parseOptionalTime("2027-01-15");
    expect(dateOnly.ok).toBe(true);
    if (dateOnly.ok) {
      expect(dateOnly.value?.toISOString()).toBe("2027-01-15T23:59:59.000Z");
    }
    expect(parseOptionalTime("not-a-date").ok).toBe(false);
  });

  it("validates avatar IDs, Asia/Shanghai period month boundaries, and node quota warning levels", () => {
    expect(DEFAULT_NODE_MONTHLY_QUOTA_BYTES).toBe(1_000_000_000_000);
    expect(VALID_AVATAR_ID_RE.test("")).toBe(true);
    expect(isValidAvatarId("")).toBe(true);
    expect(isValidAvatarId("A01")).toBe(true);
    expect(isValidAvatarId("A09")).toBe(true);
    expect(isValidAvatarId("A10")).toBe(true);
    expect(isValidAvatarId("A29")).toBe(true);
    expect(isValidAvatarId("A30")).toBe(true);

    expect(isValidAvatarId("A00")).toBe(false);
    expect(isValidAvatarId("A31")).toBe(false);
    expect(isValidAvatarId("a01")).toBe(false);
    expect(isValidAvatarId("A1")).toBe(false);
    expect(isValidAvatarId("A01.jpg")).toBe(false);
    expect(isValidAvatarId("../A01")).toBe(false);

    // 2026-12-31T15:59:59Z is 2026-12-31 23:59:59 Asia/Shanghai
    expect(currentPeriodMonth(new Date("2026-12-31T15:59:59Z"))).toBe("2026-12");
    // 2026-12-31T16:00:00Z is 2027-01-01 00:00:00 Asia/Shanghai
    expect(currentPeriodMonth(new Date("2026-12-31T16:00:00Z"))).toBe("2027-01");

    const normal = makeNodeTrafficSummary(
      "2026-12",
      500_000_000_000,
      299_000_000_000,
      DEFAULT_NODE_MONTHLY_QUOTA_BYTES
    );
    expect(normal.totalBytes).toBe(799_000_000_000);
    expect(normal.usagePercent).toBe(79.9);
    expect(normal.warningLevel).toBe("normal");

    const warning = makeNodeTrafficSummary(
      "2026-12",
      600_000_000_000,
      200_000_000_000,
      DEFAULT_NODE_MONTHLY_QUOTA_BYTES
    );
    expect(warning.usagePercent).toBe(80);
    expect(warning.warningLevel).toBe("warning");

    const exceeded = makeNodeTrafficSummary(
      "2026-12",
      700_000_000_000,
      300_000_000_000,
      DEFAULT_NODE_MONTHLY_QUOTA_BYTES
    );
    expect(exceeded.usagePercent).toBe(100);
    expect(exceeded.warningLevel).toBe("exceeded");

    const zeroQuota = makeNodeTrafficSummary("2026-12", 1000, 1000, 0);
    expect(zeroQuota.usagePercent).toBe(0);
    expect(zeroQuota.warningLevel).toBe("normal");
  });
});
