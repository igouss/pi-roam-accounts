import { arr, bool, type Context, obj, opt, type Static, str } from "@earendil-works/pi-roam/v1";
import { checkValue } from "@earendil-works/pi-roam/v1/server";
import { normalizeEndpointUrl, normalizeSubject } from "./auth.ts";
import type { AccessSnapshot } from "./contract.server.ts";

/** Hard ceiling on HTTP response bytes read from external directory or gateway endpoints (2 MiB). */
export const MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024;

/** Default per-request timeout for external IdP/directory and access-mirror HTTP calls. */
export const DEFAULT_HTTP_TIMEOUT_MS = 10_000;

const RawDirectoryUser = obj({
  subject: str({ min: 1, max: 256 }),
  name: opt(str({ max: 200 })),
  email: opt(str({ max: 256 })),
  disabled: opt(bool()),
  groups: opt(arr(str({ min: 1, max: 200 }), { max: 500 })),
});

const RawUsersResponse = obj({
  users: arr(RawDirectoryUser, { max: 50_000 }),
});

const RawDirectoryGroup = obj({
  id: str({ min: 1, max: 200 }),
  name: str({ min: 1, max: 200 }),
  members: opt(arr(str({ min: 1, max: 256 }), { max: 50_000 })),
});

const RawGroupsResponse = obj({
  groups: arr(RawDirectoryGroup, { max: 10_000 }),
});

export type DirectoryUser = {
  readonly subject: string;
  readonly name: string;
  readonly disabled: boolean;
  readonly groups: readonly string[];
};

export type DirectoryGroup = {
  readonly subject: string;
  readonly name: string;
  readonly members: readonly string[];
};

export type DirectorySnapshot = {
  readonly activeMembers: readonly { readonly subject: string; readonly name: string }[];
  readonly disabledSubjects: readonly string[];
  readonly groups: readonly DirectoryGroup[];
};

/** Safe error class carrying only fixed diagnostic text (never raw bodies or bearer secrets). */
export class DirectoryClientError extends Error {
  readonly status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.name = "DirectoryClientError";
    if (status !== undefined) {
      this.status = status;
    }
  }
}

function buildSignal(ctx: Context, timeoutMs: number): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  return ctx.abortSignal === undefined ? timeout : AbortSignal.any([ctx.abortSignal, timeout]);
}

async function readBoundedJson(
  response: Response,
  label: string,
  maxBytes: number = MAX_HTTP_RESPONSE_BYTES,
): Promise<unknown> {
  const contentLength = response.headers.get("content-length");
  if (contentLength !== null) {
    const declared = Number.parseInt(contentLength, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new DirectoryClientError(`Directory ${label} response exceeded ${maxBytes} bytes`);
    }
  }

  if (response.body === null) {
    throw new DirectoryClientError(`Directory ${label} returned an empty body`);
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new DirectoryClientError(`Directory ${label} response exceeded ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder("utf-8", { fatal: true }).decode(merged);
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new DirectoryClientError(`Directory ${label} response was not valid JSON`);
  }
}

async function fetchJsonStrict(
  url: string,
  token: string | undefined,
  label: string,
  ctx: Context,
  timeoutMs: number = DEFAULT_HTTP_TIMEOUT_MS,
): Promise<unknown> {
  const headers = new Headers({
    accept: "application/json",
  });
  if (token !== undefined && token.length > 0) {
    headers.set("authorization", `Bearer ${token}`);
  }

  let response: Response;
  try {
    response = await fetch(url, {
      method: "GET",
      headers,
      redirect: "error",
      signal: buildSignal(ctx, timeoutMs),
    });
  } catch {
    throw new DirectoryClientError(`Directory ${label} request failed, redirected, or timed out`);
  }

  if (response.status !== 200) {
    await response.body?.cancel().catch(() => undefined);
    throw new DirectoryClientError(
      `Directory ${label} request returned HTTP ${response.status}`,
      response.status,
    );
  }

  return await readBoundedJson(response, label);
}

function parseUsersResponse(raw: unknown): readonly DirectoryUser[] {
  const problem = checkValue(RawUsersResponse, raw);
  if (problem !== undefined) {
    throw new DirectoryClientError("Directory users response did not match expected schema");
  }
  const parsed = raw as Static<typeof RawUsersResponse>;

  const seen = new Set<string>();
  const users: DirectoryUser[] = [];
  for (const item of parsed.users) {
    const subject = normalizeSubject(item.subject);
    if (subject === null || seen.has(subject)) {
      throw new DirectoryClientError(
        "Directory users response contained invalid or duplicate subjects",
      );
    }
    seen.add(subject);
    const displayName = (item.name?.trim() || item.email?.trim() || subject).slice(0, 200);
    if (displayName.length === 0) {
      throw new DirectoryClientError("Directory users response contained an empty user name");
    }
    users.push({
      subject,
      name: displayName,
      disabled: item.disabled === true,
      groups: item.groups ?? [],
    });
  }
  return users;
}

function collectGroupMembers(
  rawMembers: readonly string[] | undefined,
  activeSet: ReadonlySet<string>,
  normalizedExclude: string,
): Set<string> {
  const members = new Set<string>();
  for (const member of rawMembers ?? []) {
    const normalized = normalizeSubject(member);
    if (
      normalized !== null &&
      activeSet.has(normalized) &&
      normalized.toLowerCase() !== normalizedExclude
    ) {
      members.add(normalized);
    }
  }
  return members;
}

function mergeUserGroupMemberships(
  groupsById: ReadonlyMap<string, { readonly name: string; readonly members: Set<string> }>,
  activeUsers: readonly DirectoryUser[],
  normalizedExclude: string,
): void {
  for (const user of activeUsers) {
    if (user.subject.toLowerCase() === normalizedExclude) {
      continue;
    }
    for (const groupId of user.groups) {
      groupsById.get(groupId.trim())?.members.add(user.subject);
    }
  }
}

function parseGroupsResponse(
  raw: unknown,
  activeUsers: readonly DirectoryUser[],
  excludeSubject: string,
): readonly DirectoryGroup[] {
  const problem = checkValue(RawGroupsResponse, raw);
  if (problem !== undefined) {
    throw new DirectoryClientError("Directory groups response did not match expected schema");
  }
  const parsed = raw as Static<typeof RawGroupsResponse>;

  const normalizedExclude = excludeSubject.trim().toLowerCase();
  const activeSet = new Set(activeUsers.map((u) => u.subject));
  const groupsById = new Map<string, { readonly name: string; readonly members: Set<string> }>();

  for (const item of parsed.groups) {
    const id = item.id.trim();
    const name = item.name.trim().slice(0, 200);
    if (id.length === 0 || name.length === 0 || groupsById.has(id)) {
      throw new DirectoryClientError(
        "Directory groups response contained invalid or duplicate group IDs",
      );
    }
    groupsById.set(id, {
      name,
      members: collectGroupMembers(item.members, activeSet, normalizedExclude),
    });
  }

  mergeUserGroupMemberships(groupsById, activeUsers, normalizedExclude);

  return [...groupsById.entries()].map(([subject, entry]) => ({
    subject,
    name: entry.name,
    members: [...entry.members].sort(),
  }));
}

/**
 * Fetches and strictly validates both users and groups from the external directory API.
 * Enforces `redirect: "error"`, timeouts, and bounded response sizes.
 */
export async function fetchDirectorySnapshot(
  directoryUrl: string,
  bearerToken: string | undefined,
  excludeOwnerSubject: string,
  ctx: Context,
  timeoutMs: number = DEFAULT_HTTP_TIMEOUT_MS,
): Promise<DirectorySnapshot> {
  const base = normalizeEndpointUrl(directoryUrl);
  if (base === null || base.length === 0) {
    throw new DirectoryClientError("Directory URL is invalid or not configured");
  }

  const usersRaw = await fetchJsonStrict(`${base}/v1/users`, bearerToken, "users", ctx, timeoutMs);
  const allUsers = parseUsersResponse(usersRaw);

  const activeUsers: DirectoryUser[] = [];
  const disabledSubjects: string[] = [];
  for (const user of allUsers) {
    if (user.disabled) {
      disabledSubjects.push(user.subject);
    } else {
      activeUsers.push(user);
    }
  }

  const groupsRaw = await fetchJsonStrict(
    `${base}/v1/groups`,
    bearerToken,
    "groups",
    ctx,
    timeoutMs,
  );
  const groups = parseGroupsResponse(groupsRaw, activeUsers, excludeOwnerSubject);

  return {
    activeMembers: activeUsers.map(({ subject, name }) => ({ subject, name })),
    disabledSubjects,
    groups,
  };
}

/**
 * Pushes a complete, idempotent `{ users, admissions }` access snapshot to the external gateway API.
 * Enforces `redirect: "error"`, timeouts, and constant-secret Bearer authorization.
 */
export async function pushAccessSnapshot(
  accessMirrorUrl: string,
  secret: string | undefined,
  snapshot: AccessSnapshot,
  ctx: Context,
  timeoutMs: number = DEFAULT_HTTP_TIMEOUT_MS,
): Promise<void> {
  const target = normalizeEndpointUrl(accessMirrorUrl);
  if (target === null || target.length === 0) {
    throw new DirectoryClientError("Access mirror URL is invalid or not configured");
  }

  const headers = new Headers({
    "content-type": "application/json",
    accept: "application/json",
  });
  if (secret !== undefined && secret.length > 0) {
    headers.set("authorization", `Bearer ${secret}`);
  }

  let response: Response;
  try {
    response = await fetch(target, {
      method: "PUT",
      headers,
      body: JSON.stringify({
        users: [...snapshot.users],
        admissions: [...snapshot.admissions],
      }),
      redirect: "error",
      signal: buildSignal(ctx, timeoutMs),
    });
  } catch {
    throw new DirectoryClientError("Access mirror push failed, redirected, or timed out");
  }

  await response.body?.cancel().catch(() => undefined);
  if (response.status < 200 || response.status >= 300) {
    throw new DirectoryClientError(
      `Access mirror push returned HTTP ${response.status}`,
      response.status,
    );
  }
}
