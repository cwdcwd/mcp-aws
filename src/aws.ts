// Server-side AWS resolver: maps an already-authorized (account, profile)
// grant to a two-hop role chain and runs a read-only, allowlisted operation.
//
//   base access key (mcp-host profile in ~/.aws) --AssumeRole--> McpAwsHub
//   hub session --AssumeRole--> McpAwsReadOnly in the grant's account
//                                (or McpAwsLogs for Logs ops, when the
//                                 profile's account opted in via the tag)
//   final session --> the requested read-only op
//
// Both hops are stamped with SourceIdentity so CloudTrail ties every call to
// this box. The base key never leaves this module; hub and target sessions
// are cached separately and refreshed before expiry. Nothing is logged.
//
// CloudWatch Logs ops are narrow: every argument is validated before any AWS
// call, log groups must be in the per-profile allowlist unless the profile's
// account opted in (tag -> its own Logs role, then every group), and time
// windows and result sizes stay bounded. No pass-through of input.
import { STSClient, AssumeRoleCommand, GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import {
  CloudWatchLogsClient,
  StartQueryCommand,
  GetQueryResultsCommand,
  StopQueryCommand,
  FilterLogEventsCommand,
  DescribeLogGroupsCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import { fromIni } from "@aws-sdk/credential-provider-ini";
import type { AwsResolver } from "./server.ts";
import type { Grant } from "./policy.ts";
import { log } from "./redact.ts";

// Read-only operations only. Anything else is refused before any AWS call.
export const READ_ONLY_OPS: ReadonlySet<string> = new Set([
  "GetCallerIdentity",
  "StartQuery",
  "GetQueryResults",
  "StopQuery",
  "FilterLogEvents",
  "DescribeLogGroups",
]);

const LOGS_OPS: ReadonlySet<string> = new Set([
  "StartQuery",
  "GetQueryResults",
  "StopQuery",
  "FilterLogEvents",
  "DescribeLogGroups",
]);

export const LOGS_LIMITS = {
  maxWindowSeconds: 7 * 24 * 3600, // one week per query or filter
  maxFutureSkewSeconds: 60,
  maxResults: 1000,
  maxQueryStringChars: 4000,
  maxFilterPatternChars: 1000,
  maxGroupsPerQuery: 5,
  maxDescribeResults: 50,
  minPrefixChars: 3,
  maxPrefixChars: 512,
};

// Fail closed on shape: every value must be an array of non-empty strings. A
// bare string would make includes() a substring match over the group name.
export function parseLogGroupMap(raw: unknown): Record<string, string[]> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("MCP_AWS_LOG_GROUPS_FILE must be a JSON object");
  }
  const out: Record<string, string[]> = {};
  for (const [profile, groups] of Object.entries(raw as Record<string, unknown>)) {
    if (!Array.isArray(groups) || !groups.every((g) => typeof g === "string" && g.length > 0)) {
      throw new Error(`log groups for profile ${profile} must be an array of non-empty strings`);
    }
    out[profile] = [...groups];
  }
  return out;
}

// Every value must be a role ARN string so a YAML/JSON typo can never become
// an assumeable principal shaped like an object.
export function parseLogsRoleMap(raw: unknown): Record<string, string> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("MCP_AWS_LOGS_ROLE_MAP_FILE must be a JSON object");
  }
  const out: Record<string, string> = {};
  for (const [profile, arn] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof arn !== "string" || arnAccount(arn) === undefined) {
      throw new Error(`logs role for profile ${profile} must be an iam role ARN`);
    }
    out[profile] = arn;
  }
  return out;
}

export interface StsLike {
  send(cmd: unknown): Promise<any>;
}

export interface LogsLike {
  send(cmd: unknown): Promise<any>;
}

interface SessionCreds {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
  expiration: Date;
}

export interface AwsResolverOptions {
  region: string;
  sourceIdentity: string;                       // stamped on every AssumeRole ("devpi06")
  hubRoleArn: string;                           // hop-1 role ARN, server-side config
  roleArnFor: (profile: string) => string;      // profile -> target role ARN, server-side config
  // Profile -> role ARN for Logs ops (the account opted in via the
  // `lazybaer:mcp-logs` tag). Absent/undefined = the historical read-only role
  // with the explicit group allowlist; the tagged role reaches the whole
  // account's log groups, still under the same query/result limits.
  logsRoleArnFor?: (profile: string) => string | undefined;
  logGroupsFor?: (grant: Grant) => readonly string[]; // profile -> explicit group allowlist; empty = tag decides
  baseProfile?: string;                         // ~/.aws credentials profile for the base key (default "mcp-host")
  sts?: StsLike;                                // injectable for tests: hop-1 client over base creds
  sessionClient?: (creds: SessionCreds) => StsLike;  // injectable: client over hop-1 creds (issues hop 2)
  identityClient?: (creds: SessionCreds) => StsLike; // injectable: client over hop-2 creds (identity call)
  logsClient?: (creds: SessionCreds) => LogsLike;    // injectable: CloudWatch Logs client over hop-2 creds
  now?: () => number;
  refreshSkewMs?: number;
  durationSeconds?: number;
}

interface Cached {
  client: StsLike;
  creds: SessionCreds;
  expiresAt: number;
  logs?: LogsLike;
}

function fail(code: string): never {
  throw new Error(code);
}

// Validation codes the caller may see. Anything else (AWS errors) stays masked.
export const CALLER_VISIBLE_ERRORS: ReadonlySet<string> = new Set([
  "invalid_args", "invalid_window", "log_group_not_granted", "op_not_allowed", "query_not_owned", "role_map_mismatch",
]);

function arnAccount(arn: string): string | undefined {
  // arn:aws:iam::<account>:role/<name>
  if (!/^arn:aws:iam::\d{12}:role\//.test(arn)) return undefined;
  return arn.split(":")[4];
}
export { arnAccount };

function validCreds(c: any): SessionCreds | undefined {
  if (!c?.AccessKeyId || !c?.SecretAccessKey || !c?.SessionToken || !c?.Expiration) return undefined;
  return {
    accessKeyId: c.AccessKeyId,
    secretAccessKey: c.SecretAccessKey,
    sessionToken: c.SessionToken,
    expiration: new Date(c.Expiration),
  };
}

// ---- argument validation for the Logs ops (pure; runs before any AWS call) ----

function reqString(v: unknown, max: number, min = 1): string {
  if (typeof v !== "string" || v.length < min || v.length > max) fail("invalid_args");
  return v;
}

function reqInt(v: unknown, min: number, max: number): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) fail("invalid_args");
  return v;
}

// An omitted limit defaults to the cap, so AWS-side defaults (e.g. 10k rows or
// 10k events) never apply to a call.
function optLimit(v: unknown, max: number): number {
  if (v === undefined) return max;
  return reqInt(v, 1, max);
}

const QUERY_ID_RE = /^[A-Za-z0-9-]{1,64}$/;

function queryId(args: Record<string, unknown>): string {
  const id = reqString(args.queryId, 64);
  if (!QUERY_ID_RE.test(id)) fail("invalid_args");
  return id;
}

// Times are epoch seconds in the tool API. The window is bounded, ordered,
// and may not extend into the future beyond a small skew.
function timeWindow(args: Record<string, unknown>, nowSec: number): { startTime: number; endTime: number } {
  const startTime = reqInt(args.startTime, 1, Number.MAX_SAFE_INTEGER);
  const endTime = reqInt(args.endTime, 1, Number.MAX_SAFE_INTEGER);
  if (endTime <= startTime) fail("invalid_window");
  if (endTime - startTime > LOGS_LIMITS.maxWindowSeconds) fail("invalid_window");
  if (endTime > nowSec + LOGS_LIMITS.maxFutureSkewSeconds) fail("invalid_window");
  return { startTime, endTime };
}

function allowedGroup(name: unknown, allowed: readonly string[] | undefined): string {
  // `allowed` undefined = the whole account (tagged opt-in); an array must
  // contain the name exactly.
  if (typeof name !== "string") fail("log_group_not_granted");
  if (allowed && !allowed.includes(name)) fail("log_group_not_granted");
  return name;
}

interface LogsPlan {
  command: unknown;
  shape: (out: any) => unknown;
}

// Build the one permitted command for a Logs op, or throw before any AWS call.
// `allowedGroups` is the profile's explicit group names, or undefined for the
// whole account (tag opt-in). An empty array denies everything.
export function planLogsOp(
  op: string,
  args: Record<string, unknown>,
  allowedGroups: readonly string[] | undefined,
  nowSec: number,
): LogsPlan {
  // Deny by default: a profile with no configured log groups and no tag opt-in
  // reaches no Logs op at all, including DescribeLogGroups.
  if (allowedGroups !== undefined && allowedGroups.length === 0) fail("log_group_not_granted");
  switch (op) {
    case "StartQuery": {
      const names = args.logGroupNames;
      if (!Array.isArray(names) || names.length < 1 || names.length > LOGS_LIMITS.maxGroupsPerQuery) {
        fail("invalid_args");
      }
      const logGroupNames = names.map((n) => allowedGroup(n, allowedGroups));
      // queryLanguage is deliberately not set: the default (Logs Insights QL) keeps
      // log group selection on logGroupNames, not in a SQL/PPL FROM clause.
      const queryString = reqString(args.queryString, LOGS_LIMITS.maxQueryStringChars);
      const { startTime, endTime } = timeWindow(args, nowSec);
      const limit = optLimit(args.limit, LOGS_LIMITS.maxResults);
      return {
        command: new StartQueryCommand({ logGroupNames, queryString, startTime, endTime, limit }),
        shape: (out) => ({ queryId: out.queryId }),
      };
    }
    case "GetQueryResults":
      return {
        command: new GetQueryResultsCommand({ queryId: queryId(args) }),
        shape: (out) => ({ status: out.status, results: out.results ?? [], statistics: out.statistics }),
      };
    case "StopQuery":
      return {
        command: new StopQueryCommand({ queryId: queryId(args) }),
        shape: (out) => ({ success: out.success }),
      };
    case "FilterLogEvents": {
      const logGroupName = allowedGroup(args.logGroupName, allowedGroups);
      const { startTime, endTime } = timeWindow(args, nowSec);
      const filterPattern = args.filterPattern === undefined
        ? undefined
        : reqString(args.filterPattern, LOGS_LIMITS.maxFilterPatternChars, 0);
      const limit = optLimit(args.limit, LOGS_LIMITS.maxResults);
      return {
        command: new FilterLogEventsCommand({
          logGroupName,
          startTime: startTime * 1000, // FilterLogEvents takes epoch milliseconds
          endTime: endTime * 1000,
          filterPattern,
          limit,
        }),
        shape: (out) => ({
          events: (out.events ?? []).map((e: any) => ({
            eventId: e.eventId,
            timestamp: e.timestamp,
            ingestionTime: e.ingestionTime,
            logStreamName: e.logStreamName,
            message: e.message,
          })),
          truncated: Boolean(out.nextToken),
        }),
      };
    }
    case "DescribeLogGroups": {
      // Names only, capped results. In explicit-allowlist mode the prefix must
      // name part of a configured group and results are filtered back to the
      // configured names (it does not enumerate outside of them). In
      // tag-opted-in mode the whole account's group names flow through.
      const prefix = reqString(args.logGroupNamePrefix, LOGS_LIMITS.maxPrefixChars, LOGS_LIMITS.minPrefixChars);
      if (allowedGroups !== undefined) {
        if (!allowedGroups.some((g) => g.startsWith(prefix))) fail("log_group_not_granted");
        const limit = optLimit(args.limit, LOGS_LIMITS.maxDescribeResults);
        return {
          command: new DescribeLogGroupsCommand({ logGroupNamePrefix: prefix, limit }),
          shape: (out) => ({
            logGroups: (out.logGroups ?? [])
              .map((g: any) => g.logGroupName)
              .filter((n: unknown): n is string => typeof n === "string" && allowedGroups.includes(n))
              .map((n: string) => ({ logGroupName: n })),
          }),
        };
      }
      const limit = optLimit(args.limit, LOGS_LIMITS.maxDescribeResults);
      return {
        command: new DescribeLogGroupsCommand({ logGroupNamePrefix: prefix, limit }),
        shape: (out) => ({
          logGroups: (out.logGroups ?? [])
            .map((g: any) => g.logGroupName)
            .filter((n: unknown): n is string => typeof n === "string")
            .map((n: string) => ({ logGroupName: n })),
        }),
      };
    }
    default:
      fail("op_not_allowed");
  }
}

export function createAwsResolver(opts: AwsResolverOptions): AwsResolver & { _cacheSize(): number } {
  const now = opts.now ?? Date.now;
  const skew = opts.refreshSkewMs ?? 5 * 60_000;
  const duration = opts.durationSeconds ?? 900;
  const cache = new Map<string, Cached>();
  const baseSts: StsLike = opts.sts
    ?? new STSClient({ region: opts.region, credentials: fromIni({ profile: opts.baseProfile ?? "mcp-host" }) });
  const logGroupsFor = opts.logGroupsFor ?? (() => []);
  // Query ids this server started, mapped to the profile that started them.
  // GetQueryResults/StopQuery only act on ids owned by the caller's profile.
  // Bounded: the oldest entry is evicted past MAX_TRACKED_QUERIES.
  const MAX_TRACKED_QUERIES = 1000;
  const queryOwners = new Map<string, string>();

  function sessionName(profile: string): string {
    // RoleSessionName is capped at 64 chars by STS.
    return `mcp-aws-${profile.slice(0, 40)}-${now()}`;
  }

  // The caller-visible Logs reach of a grant: an explicit allowlist always
  // narrows; with none configured, the tag opt-in opens the whole account and
  // an unlisted profile stays denied.
  function allowedGroupsFor(grant: Grant, logsArn: string | undefined): readonly string[] | undefined {
    const explicit = logGroupsFor(grant);
    if (explicit.length > 0) return explicit;
    return logsArn ? undefined : [];
  }

  async function assume(client: StsLike, roleArn: string, name: string): Promise<SessionCreds> {
    const out = await client.send(new AssumeRoleCommand({
      RoleArn: roleArn,
      RoleSessionName: name,
      SourceIdentity: opts.sourceIdentity,
      DurationSeconds: duration,
    }));
    const creds = validCreds(out?.Credentials);
    if (!creds) throw new Error("assume_role_incomplete");
    return creds;
  }

  // Hop 1: base key -> McpAwsHub. Cached once; refreshed before expiry.
  async function hubClient(): Promise<StsLike> {
    const key = "__hub__";
    const hit = cache.get(key);
    if (hit && hit.expiresAt - now() > skew) return hit.client;
    const creds = await assume(baseSts, opts.hubRoleArn, `mcp-aws-hub-${now()}`);
    log("info", "aws.hop1.refreshed", { role: opts.hubRoleArn.split(":role/")[1], expiresAt: creds.expiration.toISOString() });
    const client = opts.sessionClient
      ? opts.sessionClient(creds)
      : new STSClient({ region: opts.region, credentials: creds });
    cache.set(key, { client, creds, expiresAt: creds.expiration.getTime() });
    return client;
  }

  // Hop 2: hub session -> the target role in the grant's account (the
  // read-only role, or the logs role for Logs ops). Read-only and logs
  // sessions are cached apart so the two never bleed into each other.
  async function sessionFor(profile: string, roleArn: string, cacheKey: string): Promise<Cached> {
    const hit = cache.get(cacheKey);
    if (hit && hit.expiresAt - now() > skew) return hit;
    const hub = await hubClient();
    const creds = await assume(hub, roleArn, sessionName(profile));
    log("info", "aws.session.refreshed", { profile, role: roleArn.split(":role/")[1], expiresAt: creds.expiration.toISOString() });
    const client = opts.identityClient
      ? opts.identityClient(creds)
      : new STSClient({ region: opts.region, credentials: creds });
    const entry: Cached = { client, creds, expiresAt: creds.expiration.getTime() };
    cache.set(cacheKey, entry);
    return entry;
  }

  function logsFor(entry: Cached): LogsLike {
    if (!entry.logs) {
      entry.logs = opts.logsClient
        ? opts.logsClient(entry.creds)
        : new CloudWatchLogsClient({ region: opts.region, credentials: entry.creds });
    }
    return entry.logs;
  }

  return {
    _cacheSize: () => cache.size,
    async invoke(grant: Grant, op: string, args: Record<string, unknown> = {}) {
      if (!READ_ONLY_OPS.has(op)) {
        log("warn", "aws.op.refused", { op, reason: "not_read_only" });
        throw new Error("op_not_allowed");
      }
      // Logs ops ride the logs-capable role when the profile's account opted in
      // (tag provisioned it); everything else, and any non-opted profile, rides
      // the read-only role.
      const logsArn = LOGS_OPS.has(op) ? opts.logsRoleArnFor?.(grant.profile) : undefined;
      const targetArn = logsArn ?? opts.roleArnFor(grant.profile);
      // Defense in depth: the role maps must agree with the grant's account so
      // a role-map typo can never send a session to the wrong account.
      if (arnAccount(targetArn) !== grant.account) {
        log("warn", "aws.invoke.refused", { reason: "role_map_mismatch", account: grant.account, profile: grant.profile, role: logsArn ? "logs" : "readonly" });
        throw new Error("role_map_mismatch");
      }

      // Validate everything before any STS or Logs call. An opted-in profile
      // with no explicit group list reaches every group (undefined); an opt-in
      // with a list keeps the narrower set.
      const logsPlan = LOGS_OPS.has(op)
        ? planLogsOp(op, args, allowedGroupsFor(grant, logsArn), Math.floor(now() / 1000))
        : undefined;
      if ((op === "GetQueryResults" || op === "StopQuery")
          && queryOwners.get(String(args.queryId)) !== grant.profile) {
        log("warn", "aws.query.refused", { op, reason: "query_not_owned", profile: grant.profile });
        fail("query_not_owned");
      }

      const entry = await sessionFor(grant.profile, targetArn, logsArn ? `logs:${grant.profile}` : grant.profile);
      if (!logsPlan) {
        const out = await entry.client.send(new GetCallerIdentityCommand({}));
        // Return only non-secret identity fields.
        return { Account: out.Account, Arn: out.Arn, UserId: out.UserId };
      }
      const out = await logsFor(entry).send(logsPlan.command);
      if (op === "StartQuery" && typeof out?.queryId === "string") {
        queryOwners.set(out.queryId, grant.profile);
        if (queryOwners.size > MAX_TRACKED_QUERIES) {
          queryOwners.delete(queryOwners.keys().next().value as string);
        }
      }
      return logsPlan.shape(out);
    },
  };
}
