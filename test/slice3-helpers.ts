import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ids } from "@earendil-works/pi-roam/v1/testing";
import { waitFor, withEnv as withKitEnv } from "@igouss/pi-roam-kit/testing";
import type { AccessSnapshot } from "../contract.server.ts";

export const PLUGIN_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const PUBLIC_HOST = "pi-roam.example.ts.net";
export const PUBLIC_URL = `https://${PUBLIC_HOST}`;
export const PROXY_SECRET = "relay-shared-secret-99";
export const ACCESS_SECRET = "gateway-mirror-secret-77";
export const TEST_BY = { kind: "plugin" as const, plugin: ids.plugin("test.accounts") };

const ENV_KEYS = [
  "PI_ROAM_PUBLIC_URL",
  "PI_ROAM_ACCOUNTS_OWNER",
  "PI_ROAM_ACCOUNTS_DIRECTORY_URL",
  "PI_ROAM_ACCOUNTS_DIRECTORY_TOKEN",
  "PI_ROAM_ACCOUNTS_ACCESS_MIRROR_URL",
  "PI_ROAM_ACCOUNTS_ACCESS_SECRET",
  "PI_ROAM_ACCOUNTS_PROXY_SECRET",
  "PI_ROAM_ACCOUNTS_AUTO_PROVISION",
  "PI_ROAM_ACCOUNTS_ENABLED",
] as const;

type EnvKey = (typeof ENV_KEYS)[number];

export function withEnv<T>(env: Partial<Record<EnvKey, string>>, fn: () => Promise<T>): Promise<T> {
  const cleared: Record<string, string> = {};
  for (const key of ENV_KEYS) {
    cleared[key] = "";
  }
  return withKitEnv({ ...cleared, ...env }, fn);
}

export async function startMockGateway(expectedSecret: string): Promise<{
  readonly url: string;
  readonly snapshots: AccessSnapshot[];
  readonly latest: () => AccessSnapshot | undefined;
  readonly close: () => Promise<void>;
}> {
  const snapshots: AccessSnapshot[] = [];
  const server: Server = createServer((req, res) => {
    if (req.method === "PUT" && req.url === "/v1/access") {
      if (req.headers.authorization !== `Bearer ${expectedSecret}`) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "unauthorized" }));
        return;
      }
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as AccessSnapshot;
        snapshots.push(parsed);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolveListen) => {
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}/v1/access`,
    snapshots,
    latest: () => snapshots.at(-1),
    close: () =>
      new Promise<void>((resolveClose, reject) => {
        server.close((err) => (err ? reject(err) : resolveClose()));
      }),
  };
}

export function waitUntilCondition(
  check: () => boolean,
  label: string,
  timeoutMs = 10_000,
): Promise<void> {
  return waitFor(check, { label, timeoutMs, intervalMs: 25 });
}
