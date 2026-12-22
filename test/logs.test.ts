import { test } from "node:test";
import assert from "node:assert/strict";
import { createAwsResolver, planLogsOp, parseLogGroupMap, READ_ONLY_OPS, LOGS_LIMITS } from "../src/aws.ts";
import type { Grant } from "../src/policy.ts";

const HUB_ARN = "arn:aws:iam::169011556980:role/McpAwsHub";
const TOOLS_ARN = "arn:aws:iam::169011556980:role/McpAwsReadOnly";
const TOOLS: Grant = { account: "169011556980", profile: "mcp-tools" };
const DEV_GROUP = "/town/dev/event-log";
const NOW = 1_800_000_000_000; // ms
const NOW_S = NOW / 1000;

function harness(
  logOut: (cmd: any) => any = () => ({}),
  cfg: { logsArnFor?: (profile: string) => string | undefined } = {},
) {
  const calls: string[] = [];
  const logCmds: any[] = [];
  let serial = 0;
  const expiry = NOW + 3600_000;
  const sts = {
    async send(cmd: any) {
      if (cmd.constructor?.name === "AssumeRoleCommand") {
        calls.push(`assume:${cmd.input.RoleArn}`);
        serial++;
        return { Credentials: { AccessKeyId: "ASIAAAAAAAAAAAAAAAAA", SecretAccessKey: "s".repeat(40), SessionToken: `t${serial}`, Expiration: new Date(expiry).toISOString() } };
      }
      calls.push("sts:send");
      return { Account: "169011556980", Arn: "arn:x", UserId: "AROA" };
    },
  };
  const logs = {
    async send(cmd: any) {
      calls.push(`logs:${cmd.constructor?.name}`);
      logCmds.push(cmd);
      return logOut(cmd);
    },
  };
  const r = createAwsResolver({
    region: "us-east-1",
    sourceIdentity: "devpi06",
    hubRoleArn: HUB_ARN,
    roleArnFor: () => TOOLS_ARN,
    logGroupsFor: (g) => (g.profile === "mcp-tools" ? [DEV_GROUP] : []),
    logsRoleArnFor: cfg.logsArnFor,
    sts: sts as any,
    sessionClient: () => sts as any,
    identityClient: () => sts as any,
    logsClient: () => logs as any,
    now: () => NOW,
  });
  return { r, calls, logCmds };
}

const window = { startTime: NOW_S - 3600, endTime: NOW_S - 60 };

test("policy: read-only set includes exactly the five Logs ops plus identity", () => {
  assert.deepEqual([...READ_ONLY_OPS].sort(), [
    "DescribeLogGroups", "FilterLogEvents", "GetCallerIdentity", "GetQueryResults", "StartQuery", "StopQuery",
  ]);
});

test("positive: StartQuery goes through hub->target chain then Logs with bounded window", async () => {
  const h = harness(() => ({ queryId: "q-123" }));
  const out = await h.r.invoke(TOOLS, "StartQuery", {
    logGroupNames: [DEV_GROUP], queryString: "fields @message | limit 5", ...window, limit: 5,
  });
  assert.deepEqual(out, { queryId: "q-123" });
  assert.deepEqual(h.calls, [`assume:${HUB_ARN}`, `assume:${TOOLS_ARN}`, "logs:StartQueryCommand"]);
  assert.deepEqual(h.logCmds[0].input.logGroupNames, [DEV_GROUP]);
  assert.equal(h.logCmds[0].input.startTime, window.startTime);
});

test("positive: GetQueryResults returns status and results only", async () => {
  const h = harness((cmd) => (cmd.constructor?.name === "StartQueryCommand"
    ? { queryId: "abc-123" }
    : { status: "Complete", results: [[{ field: "@message", value: "x" }]], statistics: { recordsMatched: 1 }, queryId: "secret-ish", extra: 1 }));
  await h.r.invoke(TOOLS, "StartQuery", { logGroupNames: [DEV_GROUP], queryString: "fields 1", ...window });
  const out: any = await h.r.invoke(TOOLS, "GetQueryResults", { queryId: "abc-123" });
  assert.equal(out.status, "Complete");
  assert.equal(out.extra, undefined);
  assert.equal(out.queryId, undefined);
});

test("positive: FilterLogEvents converts seconds to ms and returns trimmed events", async () => {
  const h = harness(() => ({ events: [{ eventId: "e1", timestamp: 1, ingestionTime: 2, logStreamName: "s", message: "m", extraField: 9 }], nextToken: "more" }));
  const out: any = await h.r.invoke(TOOLS, "FilterLogEvents", { logGroupName: DEV_GROUP, filterPattern: "{ $.detail.town = \"x\" }", ...window, limit: 10 });
  assert.equal(h.logCmds[0].input.startTime, window.startTime * 1000);
  assert.equal(out.events[0].extraField, undefined);
  assert.equal(out.truncated, true);
});

test("positive: DescribeLogGroups returns names only", async () => {
  const h = harness(() => ({ logGroups: [{ logGroupName: DEV_GROUP, arn: "arn:x", storedBytes: 1 }] }));
  const out: any = await h.r.invoke(TOOLS, "DescribeLogGroups", { logGroupNamePrefix: "/town/" });
  assert.deepEqual(out, { logGroups: [{ logGroupName: DEV_GROUP }] });
});

test("negative: unknown op refused before any STS or Logs call", async () => {
  const h = harness();
  await assert.rejects(h.r.invoke(TOOLS, "PutLogEvents", {}), /op_not_allowed/);
  await assert.rejects(h.r.invoke(TOOLS, "DeleteLogGroup", { logGroupName: DEV_GROUP }), /op_not_allowed/);
  assert.deepEqual(h.calls, []);
});

test("negative: log group outside the profile allowlist is refused before AWS", async () => {
  const h = harness();
  await assert.rejects(h.r.invoke(TOOLS, "FilterLogEvents", { logGroupName: "/prod/secrets", ...window }), /log_group_not_granted/);
  await assert.rejects(h.r.invoke(TOOLS, "StartQuery", { logGroupNames: [DEV_GROUP, "/prod/x"], queryString: "fields 1", ...window }), /log_group_not_granted/);
  assert.deepEqual(h.calls, []);
});

test("negative: profile with no log-group grant denies all Logs ops", async () => {
  const h = harness();
  const other: Grant = { account: "169011556980", profile: "mcp-other" };
  await assert.rejects(h.r.invoke(other, "DescribeLogGroups", { logGroupNamePrefix: "/town" }), /log_group_not_granted/);
  await assert.rejects(h.r.invoke(other, "FilterLogEvents", { logGroupName: DEV_GROUP, ...window }), /log_group_not_granted/);
  assert.deepEqual(h.calls, []);
});

test("negative: time windows must be ordered, bounded and not in the future", () => {
  const base = { logGroupName: DEV_GROUP };
  assert.throws(() => planLogsOp("FilterLogEvents", { ...base, startTime: 100, endTime: 100 }, [DEV_GROUP], NOW_S), /invalid_window/);
  assert.throws(() => planLogsOp("FilterLogEvents", { ...base, startTime: 100, endTime: 99 }, [DEV_GROUP], NOW_S), /invalid_window/);
  assert.throws(() => planLogsOp("FilterLogEvents", { ...base, startTime: 1, endTime: LOGS_LIMITS.maxWindowSeconds + 2 }, [DEV_GROUP], NOW_S), /invalid_window/);
  assert.throws(() => planLogsOp("FilterLogEvents", { ...base, startTime: NOW_S - 60, endTime: NOW_S + 3600 }, [DEV_GROUP], NOW_S), /invalid_window/);
});

test("negative: missing, non-integer or oversized arguments are rejected", () => {
  assert.throws(() => planLogsOp("StartQuery", { logGroupNames: [DEV_GROUP], ...window }, [DEV_GROUP], NOW_S), /invalid_args/); // no queryString
  assert.throws(() => planLogsOp("StartQuery", { logGroupNames: [], queryString: "x", ...window }, [DEV_GROUP], NOW_S), /invalid_args/);
  assert.throws(() => planLogsOp("StartQuery", { logGroupNames: [DEV_GROUP], queryString: "x", startTime: 1.5, endTime: 9 }, [DEV_GROUP], NOW_S), /invalid_args/);
  assert.throws(() => planLogsOp("StartQuery", { logGroupNames: [DEV_GROUP], queryString: "x".repeat(LOGS_LIMITS.maxQueryStringChars + 1), ...window }, [DEV_GROUP], NOW_S), /invalid_args/);
  assert.throws(() => planLogsOp("StartQuery", { logGroupNames: [DEV_GROUP], queryString: "x", ...window, limit: LOGS_LIMITS.maxResults + 1 }, [DEV_GROUP], NOW_S), /invalid_args/);
  assert.throws(() => planLogsOp("StartQuery", { logGroupNames: Array(LOGS_LIMITS.maxGroupsPerQuery + 1).fill(DEV_GROUP), queryString: "x", ...window }, [DEV_GROUP], NOW_S), /invalid_args/);
});

test("negative: query ids must match the id pattern", () => {
  // allowlist is non-empty here so these exercise id validation, not the deny-by-default gate
  assert.throws(() => planLogsOp("GetQueryResults", { queryId: "../../etc" }, [DEV_GROUP], NOW_S), /invalid_args/);
  assert.throws(() => planLogsOp("StopQuery", { queryId: "a".repeat(65) }, [DEV_GROUP], NOW_S), /invalid_args/);
});

test("negative: DescribeLogGroups prefix must be non-trivial", () => {
  assert.throws(() => planLogsOp("DescribeLogGroups", { logGroupNamePrefix: "/" }, [DEV_GROUP], NOW_S), /invalid_args/);
  assert.throws(() => planLogsOp("DescribeLogGroups", {}, [DEV_GROUP], NOW_S), /invalid_args/);
});

test("negative: role ARN account mismatch still fails closed for Logs ops", async () => {
  const calls: string[] = [];
  const bad = createAwsResolver({
    region: "us-east-1", sourceIdentity: "devpi06", hubRoleArn: HUB_ARN,
    roleArnFor: () => "arn:aws:iam::477582241276:role/McpAwsReadOnly",
    logGroupsFor: () => [DEV_GROUP],
    sts: { send: async (c: any) => { calls.push(c.constructor?.name); return {}; } } as any,
    now: () => NOW,
  });
  await assert.rejects(bad.invoke(TOOLS, "DescribeLogGroups", { logGroupNamePrefix: "/town" }), /role_map_mismatch/);
  assert.deepEqual(calls, []);
});

test("positive: omitted limit defaults to the cap on StartQuery and FilterLogEvents", async () => {
  const h = harness(() => ({ queryId: "q-1", events: [] }));
  await h.r.invoke(TOOLS, "StartQuery", { logGroupNames: [DEV_GROUP], queryString: "fields 1", ...window });
  await h.r.invoke(TOOLS, "FilterLogEvents", { logGroupName: DEV_GROUP, ...window });
  assert.equal(h.logCmds[0].input.limit, LOGS_LIMITS.maxResults);
  assert.equal(h.logCmds[1].input.limit, LOGS_LIMITS.maxResults);
});

test("positive: DescribeLogGroups filters results back to granted names", async () => {
  const h = harness(() => ({ logGroups: [{ logGroupName: DEV_GROUP }, { logGroupName: "/town/prod/secret" }] }));
  const out: any = await h.r.invoke(TOOLS, "DescribeLogGroups", { logGroupNamePrefix: "/town/" });
  assert.deepEqual(out, { logGroups: [{ logGroupName: DEV_GROUP }] });
});

test("negative: DescribeLogGroups prefix outside any granted group is refused", () => {
  assert.throws(() => planLogsOp("DescribeLogGroups", { logGroupNamePrefix: "/prod" }, [DEV_GROUP], NOW_S), /log_group_not_granted/);
});

test("positive: StopQuery on a query the same profile started succeeds", async () => {
  const h = harness((cmd) => (cmd.constructor?.name === "StartQueryCommand" ? { queryId: "q-own-1" } : { success: true }));
  await h.r.invoke(TOOLS, "StartQuery", { logGroupNames: [DEV_GROUP], queryString: "fields 1", ...window });
  const out: any = await h.r.invoke(TOOLS, "StopQuery", { queryId: "q-own-1" });
  assert.deepEqual(out, { success: true });
});

test("negative: GetQueryResults/StopQuery refuse query ids this profile did not start", async () => {
  const h = harness();
  await assert.rejects(h.r.invoke(TOOLS, "GetQueryResults", { queryId: "not-started-1" }), /query_not_owned/);
  await assert.rejects(h.r.invoke(TOOLS, "StopQuery", { queryId: "not-started-1" }), /query_not_owned/);
  assert.deepEqual(h.calls, []);
});

test("negative: query started by one profile is not usable by another", async () => {
  const h = harness(() => ({ queryId: "q-shared-1" }));
  await h.r.invoke(TOOLS, "StartQuery", { logGroupNames: [DEV_GROUP], queryString: "fields 1", ...window });
  const other: Grant = { account: "169011556980", profile: "mcp-other" };
  const r2 = createAwsResolver({
    region: "us-east-1", sourceIdentity: "devpi06", hubRoleArn: HUB_ARN,
    roleArnFor: () => TOOLS_ARN, logGroupsFor: (g) => (g.profile === "mcp-other" ? [DEV_GROUP] : [DEV_GROUP]),
    sts: { send: async () => ({ Credentials: { AccessKeyId: "A", SecretAccessKey: "s", SessionToken: "t", Expiration: new Date(NOW + 3600_000).toISOString() } }) } as any,
    sessionClient: () => ({ send: async () => ({}) }) as any,
    identityClient: () => ({ send: async () => ({}) }) as any,
    logsClient: () => ({ send: async () => ({}) }) as any,
    now: () => NOW,
  });
  await assert.rejects(r2.invoke(other, "GetQueryResults", { queryId: "q-shared-1" }), /query_not_owned/);
});

test("config: log-group map must be a map of arrays of non-empty strings", () => {
  assert.deepEqual(parseLogGroupMap({ "mcp-tools": [DEV_GROUP] }), { "mcp-tools": [DEV_GROUP] });
  assert.throws(() => parseLogGroupMap([DEV_GROUP]), /must be a JSON object/);
  assert.throws(() => parseLogGroupMap(null), /must be a JSON object/);
  assert.throws(() => parseLogGroupMap({ "mcp-tools": "/town" }), /array of non-empty strings/);
  assert.throws(() => parseLogGroupMap({ "mcp-tools": ["", DEV_GROUP] }), /array of non-empty strings/);
  assert.throws(() => parseLogGroupMap({ "mcp-tools": [1] }), /array of non-empty strings/);
});

test("negative: substring of a granted group name is not a granted group", async () => {
  const h = harness();
  await assert.rejects(h.r.invoke(TOOLS, "FilterLogEvents", { logGroupName: "/town", ...window }), /log_group_not_granted/);
  await assert.rejects(h.r.invoke(TOOLS, "FilterLogEvents", { logGroupName: "/", ...window }), /log_group_not_granted/);
  assert.deepEqual(h.calls, []);
});

// ---- logs-capable role (account-level opt-in via the tag) ----

const LOGS_ARN = "arn:aws:iam::169011556980:role/McpAwsLogs";
const optedIn = () => harness(() => ({}), { logsArnFor: (p) => (p === "mcp-tools" ? LOGS_ARN : undefined) });

test("opted-in profile routes Logs ops through the logs role, not the read-only role", async () => {
  const h = optedIn();
  await h.r.invoke(TOOLS, "StartQuery", { logGroupNames: [DEV_GROUP], queryString: "fields 1", ...window });
  assert.deepEqual(h.calls, [`assume:${HUB_ARN}`, `assume:${LOGS_ARN}`, "logs:StartQueryCommand"]);
});

test("opted-in profile's identity op still uses the read-only role, with sessions kept apart", async () => {
  const h = optedIn();
  await h.r.invoke(TOOLS, "GetCallerIdentity", {});
  await h.r.invoke(TOOLS, "StartQuery", { logGroupNames: [DEV_GROUP], queryString: "fields 1", ...window });
  await h.r.invoke(TOOLS, "GetCallerIdentity", {});
  assert.deepEqual(h.calls, [
    `assume:${HUB_ARN}`, `assume:${TOOLS_ARN}`, "sts:send",
    `assume:${LOGS_ARN}`, "logs:StartQueryCommand", "sts:send",
  ]);
});

test("opted-in profile without a group list reaches any log group (tag = the whole account)", async () => {
  const h = harness(() => ({ queryId: "q-all-1" }), { logsArnFor: () => LOGS_ARN });
  const other: { account: string; profile: string } = { account: "169011556980", profile: "mcp-other" };
  const out: any = await h.r.invoke(other, "StartQuery", { logGroupNames: ["/some/other/group"], queryString: "fields 1", ...window });
  assert.deepEqual(out, { queryId: "q-all-1" });
  assert.deepEqual(h.logCmds[0].input.logGroupNames, ["/some/other/group"]);
  await h.r.invoke(other, "DescribeLogGroups", { logGroupNamePrefix: "/zzz" }); // no log_group_not_granted though no group is configured
});

test("DescribeLogGroups on an opted-in profile returns the account's groups unfiltered", async () => {
  const h = harness(() => ({ logGroups: [{ logGroupName: DEV_GROUP }, { logGroupName: "/prod/not-configured" }] }), { logsArnFor: () => LOGS_ARN });
  const other: { account: string; profile: string } = { account: "169011556980", profile: "mcp-other" };
  const out: any = await h.r.invoke(other, "DescribeLogGroups", { logGroupNamePrefix: "/prod" });
  // The stub returns both groups regardless of prefix; the point is that
  // neither is filtered back to a configured name.
  assert.deepEqual(out, { logGroups: [{ logGroupName: DEV_GROUP }, { logGroupName: "/prod/not-configured" }] });
});

test("not opted in: the explicit allowlist scope still goes through the read-only role", async () => {
  // mcp-tools has an allowlist but logsArnFor leaves it undefined -> historical scoped mode
  const h = harness(() => ({ queryId: "q-legacy" }));
  await h.r.invoke(TOOLS, "StartQuery", { logGroupNames: [DEV_GROUP], queryString: "fields 1", ...window });
  assert.deepEqual(h.calls, [`assume:${HUB_ARN}`, `assume:${TOOLS_ARN}`, "logs:StartQueryCommand"]);
});

test("logs role in the wrong account fails closed before any STS call", async () => {
  const h = harness(() => ({}), { logsArnFor: () => "arn:aws:iam::477582241276:role/McpAwsLogs" });
  await assert.rejects(h.r.invoke(TOOLS, "DescribeLogGroups", { logGroupNamePrefix: "/town" }), /role_map_mismatch/);
  assert.deepEqual(h.calls, []);
});

test("not opted in: a profile with no explicit groups stays denied, with no calls", async () => {
  const h = harness(() => ({}), { logsArnFor: () => undefined });
  const other: Grant = { account: "169011556980", profile: "mcp-other" };
  await assert.rejects(h.r.invoke(other, "DescribeLogGroups", { logGroupNamePrefix: "/town" }), /log_group_not_granted/);
  assert.deepEqual(h.calls, []);
});

test("all-accounts mode still enforces argument and window validation", () => {
  assert.throws(() => planLogsOp("FilterLogEvents", { logGroupName: "/town/dev/event-log", startTime: 100, endTime: 100 }, undefined, NOW_S), /invalid_window/);
  assert.throws(() => planLogsOp("StartQuery", { logGroupNames: [], queryString: "x", ...window }, undefined, NOW_S), /invalid_args/);
});

test("all-accounts mode keeps query ownership per profile", async () => {
  const h = harness((cmd) => (cmd.constructor?.name === "StartQueryCommand" ? { queryId: "q-opt-1" } : { success: true }), { logsArnFor: () => LOGS_ARN });
  await h.r.invoke(TOOLS, "StartQuery", { logGroupNames: [DEV_GROUP], queryString: "fields 1", ...window });
  const other: Grant = { account: "169011556980", profile: "mcp-other" };
  await assert.rejects(h.r.invoke(other, "StopQuery", { queryId: "q-opt-1" }), /query_not_owned/);
  const out: any = await h.r.invoke(TOOLS, "StopQuery", { queryId: "q-opt-1" });
  assert.equal(out.success, true);
});
