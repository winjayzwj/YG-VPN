import { describe, expect, it } from "vitest";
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
});
