# mcp-aws operations notes (3gf-10.x)

## Shape
- `src/policy.ts`: one fleet-wide (account, profile) allowlist. Deny by default. No per-caller policy: caller authentication happens at the gateway in front of this server (per-agent LiteLLM gateway keys, same as every other MCP).
- `src/server.ts`: Streamable-HTTP-style JSON-RPC on `node:http`, POST `/mcp`. No bearer-token handling — the endpoint trusts the LAN fence that only lets the gateway host reach it and enforces the fleet allowlist on every call.
- `src/aws.ts`: two-hop role chain via `@aws-sdk/client-sts` + `@aws-sdk/credential-provider-ini`: base key (`mcp-host` profile in `~/.aws`) → AssumeRole `McpAwsHub` (hop 1) → AssumeRole `McpAwsReadOnly` in the grant's account (hop 2) → GetCallerIdentity. Both hops stamp `SourceIdentity` so CloudTrail ties calls to this box. Hub and target sessions are cached separately and refreshed 5 minutes before expiry. Only read-only ops are allowed: GetCallerIdentity, plus CloudWatch Logs StartQuery, GetQueryResults, StopQuery, FilterLogEvents and DescribeLogGroups (see Logs guardrails). The role-map ARN's account segment must match the grant or the call fails closed (`role_map_mismatch`).
- `src/redact.ts`: log redaction for key ids, session tokens, secrets and bearer tokens.
- `src/main.ts`: env-driven entry point (see header comment for variables).

## Read-only ops
- Identity: `GetCallerIdentity`.
- CloudWatch Logs (fleet-ops-n37.31.11, Layer 1): `StartQuery`, `GetQueryResults`, `StopQuery`, `FilterLogEvents`, `DescribeLogGroups`.
- Logs guardrails, enforced before any STS or Logs call: a profile reaches Logs only if `MCP_AWS_LOG_GROUPS_FILE` lists log groups for it (deny by default, including DescribeLogGroups); group names must be on that list; time windows are epoch seconds, ordered, at most 7 days, not beyond 60 s in the future; result limits capped (1000 events/rows, 50 group names); query ids match `^[A-Za-z0-9-]{1,64}$`; responses are trimmed to named fields.
- IAM for these ops is Layer 2 (owner action), not part of this code.

## Dependencies (owner-approved, pinned, save-exact)
- `@aws-sdk/client-cloudwatch-logs@3.1165.0` (added for the Logs ops, fleet-ops-n37.31.11 Layer 1; owner green-light on that bead covers it)
- `@modelcontextprotocol/sdk@1.32.2`
- `@aws-sdk/client-sts@3.1165.0`
- `@aws-sdk/credential-provider-ini@3.973.28` (added 2026-11-12 for the profile-chained base credentials; owner-approved as part of the gateway-key rework)
- `zod@4.6.7`

Approved by lazybaer in Slack 2026-11-10. Reverting them would be a policy change.

## Deployment (owner gated)
- Build on devpi06: `docker buildx build --platform linux/arm64 -t mcp-aws:<sha> .` from the merged tree, then update the compose `image:` pin.
- Secrets: the base AWS identity lives in `/home/cwd/.aws/credentials` (`[mcp-host]`, 0600, host secret store, never in the repo). `~/.aws` is mounted read-only into the container. Role ARNs and the fleet allowlist are non-secret config in `runtime/`.
- Roles: `McpAwsHub` and `McpAwsReadOnly` only, read-only scope enforced by IAM + the `READ_ONLY_OPS` set.
- Network fence is mandatory: the port carries no bearer gate any more, so a DOCKER-USER rule must limit :3009 to the gateway host before the ungated image goes live.

## Verification
- `npm test` (`node --test --experimental-strip-types test/*.test.ts`): 55 tests, unit and HTTP integration, all with stub transports. No live AWS calls. (Explicit file glob: passing a directory fails on Node 24.)

## CloudWatch Logs guardrails (fleet-ops-n37.31.11)
- Log groups are granted per profile via `MCP_AWS_LOG_GROUPS_FILE`; the file must be a JSON object of arrays of non-empty strings (validated at startup, fail closed). Absent or unlisted profile = no Logs op reaches AWS.
- Group names are exact-match checked (`Object.hasOwn` on config, `includes` on the granted list).
- DescribeLogGroups is only allowed for a prefix of a granted group name, and results are filtered back to granted names. It does not enumerate the account. Group names come from config; discovery is not a prerequisite.
- Omitted `limit` defaults to the cap (1000 events/rows; 50 group names).
- GetQueryResults/StopQuery only act on query ids this server started for the same profile (in-memory, bounded to 1000 ids; a restart forgets them).
- Validation codes (`invalid_args`, `invalid_window`, `log_group_not_granted`, `op_not_allowed`, `query_not_owned`, `role_map_mismatch`) are returned to the caller; AWS errors stay masked as `upstream error`.
- Per-op args and units are described in the tool's `args` description (times are epoch seconds).
- Live checks after deploy: gateway-key initialize/tools/list/tools/call on hub + one target account; no-auth and foreign-source requests must be rejected by the gateway or the fence respectively.
