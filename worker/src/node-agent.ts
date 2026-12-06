import { createHash, createHmac } from "node:crypto";
import { randomHex } from "./crypto.js";
import type { WorkerEnv } from "./types.js";

export interface NodeAgentPeerSpec {
  publicKey: string;
  allowedIPs: string;
  presharedKey?: string;
}

export interface NodeAgentClient {
  readonly enabled: boolean;
  putPeer(spec: NodeAgentPeerSpec): Promise<void>;
  deletePeer(publicKey: string): Promise<void>;
  reconcilePeers(
    peers: readonly { publicKey: string; allowedIPs: string }[],
    dryRun?: boolean
  ): Promise<void>;
}

/**
 * Computes the HMAC-SHA256 signature matching yg-node-agent's auth middleware:
 *   hex(HMAC-SHA256(secret, method + "\n" + path + "\n" + timestamp + "\n" + nonce + "\n" + sha256Hex(body)))
 */
export function signNodeAgentRequest(params: {
  secret: string;
  method: string;
  path: string;
  timestamp: string;
  nonce: string;
  body: string;
}): string {
  const bodyHash = createHash("sha256")
    .update(params.body, "utf8")
    .digest("hex");
  const canonical = `${params.method.toUpperCase()}\n${params.path}\n${params.timestamp}\n${params.nonce}\n${bodyHash}`;
  return createHmac("sha256", Buffer.from(params.secret, "utf8"))
    .update(canonical, "utf8")
    .digest("hex");
}

export function createNodeAgentClient(
  env: Pick<WorkerEnv, "NODE_AGENT_URL" | "NODE_AGENT_SECRET">,
  options?: {
    fetchFn?: typeof fetch;
    nowFn?: () => Date;
  }
): NodeAgentClient {
  const baseUrl = (env.NODE_AGENT_URL ?? "").trim().replace(/\/+$/, "");
  const secret = (env.NODE_AGENT_SECRET ?? "").trim();

  if (!baseUrl || !secret) {
    return {
      enabled: false,
      async putPeer() {},
      async deletePeer() {},
      async reconcilePeers() {},
    };
  }

  const fetchFn = options?.fetchFn ?? fetch;
  const nowFn = options?.nowFn ?? (() => new Date());

  const sendSigned = async (
    method: "PUT" | "DELETE" | "POST",
    path: string,
    payload?: unknown
  ): Promise<void> => {
    const fullUrl = `${baseUrl}${path}`;
    const canonicalPath = new URL(fullUrl).pathname;
    const body = payload === undefined ? "" : JSON.stringify(payload);
    const timestamp = String(Math.floor(nowFn().getTime() / 1000));
    const nonce = randomHex(16);
    const signature = signNodeAgentRequest({
      secret,
      method,
      path: canonicalPath,
      timestamp,
      nonce,
      body,
    });

    const headers: Record<string, string> = {
      "X-YG-Timestamp": timestamp,
      "X-YG-Nonce": nonce,
      "X-YG-Signature": signature,
    };
    if (body !== "") {
      headers["Content-Type"] = "application/json";
    }

    try {
      const resp = await fetchFn(fullUrl, {
        method,
        headers,
        body: body === "" ? undefined : body,
        signal: AbortSignal.timeout(5000),
      });
      if (!resp.ok) {
        console.error(
          JSON.stringify({
            message: "node_agent_push_non_2xx",
            method,
            path,
            status: resp.status,
          })
        );
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          message: "node_agent_push_failed",
          method,
          path,
          error: err instanceof Error ? err.message : String(err),
        })
      );
    }
  };

  return {
    enabled: true,
    async putPeer(spec) {
      const pub = spec.publicKey.trim();
      if (!pub) {
        return;
      }
      const path = `/agent/v1/peers/${encodeURIComponent(pub)}`;
      await sendSigned("PUT", path, {
        allowedIPs: spec.allowedIPs,
        presharedKey: spec.presharedKey ?? "",
      });
    },
    async deletePeer(publicKey) {
      const pub = publicKey.trim();
      if (!pub) {
        return;
      }
      const path = `/agent/v1/peers/${encodeURIComponent(pub)}`;
      await sendSigned("DELETE", path);
    },
    async reconcilePeers(peers, dryRun = false) {
      await sendSigned("POST", "/agent/v1/peers/reconcile", {
        peers,
        dryRun,
      });
    },
  };
}
