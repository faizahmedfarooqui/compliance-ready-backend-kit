# Changelog

Notable changes per release. Written for someone deciding whether to adopt or upgrade, so it says what
changed and what it means rather than restating commit subjects.

Versions follow [semantic versioning](https://semver.org/). The kit is pre-1.0, so minor versions may
change behaviour; each entry says so where it does.

**Statuses in this file mean what they mean in [COMPLIANCE.md](./COMPLIANCE.md).** A capability listed
here as added is a capability that file marks Implemented, and `pnpm verify:claims` will reproduce the
evidence for it. Nothing is listed here that cannot be checked that way.

## Unreleased

### Changed

These change what a client or an operator observes. Read them before upgrading.

- **`TRUST_PROXY` is a list of trusted proxy addresses, and `true` is refused at boot.** It was a boolean,
  and `true` made Fastify trust every hop in `X-Forwarded-For`, so `request.ip` was the leftmost entry, the
  one the client writes. That was spoofable not only with no proxy in front, as the docs warned, but also
  behind a proxy that appends to the header, AWS ALB's default, which is the deployment `true` was meant
  for. Any caller could choose its own rate-limit bucket, defeating the request limits and the login
  throttle's address counter; the per-account counter was unaffected. Set it to your proxies' addresses or
  CIDR blocks (`TRUST_PROXY=10.0.0.0/8`), or `uniquelocal` for every private range. `true`, `1` and other
  hop counts now fail at boot with an explanation; empty and `false` still trust nothing.
- **The login throttle fails closed when Redis is unreachable.** If either of its counters cannot be read,
  the attempt is refused with a 429 and `Retry-After: 1`, and recorded as `auth.login.throttled` with
  `reason: throttle_unavailable`. Logging in is unavailable for the length of a Redis outage; every other
  route and every issued token keeps working. It used to fail open, so an outage switched brute-force
  throttling off entirely, which contradicted the rule docs/rate-limiting.md stated. `RATE_LIMIT_FAIL_OPEN`
  still governs the request tiers, and only them.
- **A request carrying two `Authorization` headers is refused with 401**, on data routes and on the control
  plane. Node keeps only the first of two, so such a request used to be judged on whichever came first.
- **IPv6 clients are rate limited per /64**, in the client-wide, per-route and login-address budgets, so
  clients sharing one /64 share a budget. IPv4-mapped addresses count as IPv4. Only reachable behind a
  proxy with `TRUST_PROXY` set.
- **Every response that does not set its own `Cache-Control` is `no-store`**, and all responses carry
  `X-Content-Type-Options: nosniff`. The JWKS keeps its cacheable `public, max-age=300` header.
- **The service refuses to start when `KEY_ENCRYPTION_KEY` equals `CONTROL_PLANE_API_KEY`**, compared as decoded
  key bytes, since two different base64url spellings can decode to one key.
- **The restricted database role gets `SELECT` only on `config_keys`.** The service never writes that table,
  so `packages/db/sql/restricted-role.sql` no longer grants it write access, and re-running the file over a
  database set up by an earlier version removes it. Run `keys:init`, `keys:rotate` and `keys:revoke` as the
  owning role, as docs/deployment.md's migrator image already does; as `crbk_app` they now fail with 42501.
- **The runtime image's files belong to root.** The service still runs as the unprivileged `node` user, but it
  can no longer rewrite its own code, or the SQL that provisioning applies to every new tenant database,
  immutability triggers included. The image used to give that user ownership of both. Anything that wrote
  under `/app` at runtime needs a mounted volume instead.
- **`docker-compose.yml` publishes Postgres and Redis on 127.0.0.1 only.** It used to publish them on every
  interface, so the development databases were reachable from other machines on the same network.

### Fixed

- **The container image builds again.** It had not built since the upgrade to pnpm 11, because pnpm 10 made
  `pnpm deploy` refuse a workspace that does not inject its packages, and nothing noticed for a month
  because no workflow built the image. The Dockerfile passes `--legacy`, and a new CI job, Container image,
  builds both targets on every push and pull request, then boots the runtime with Postgres and Redis
  unreachable and fails unless it reports the version in package.json, passes its own HEALTHCHECK, and
  cannot write its code or the provisioning SQL.
- **The key registry no longer trusts a stored public key on its own.** Each signing key's published JWK is
  checked against its KEK-wrapped private key, and a mismatch keeps the key out of use, so write access to
  `config_keys` is no longer enough to substitute a verification key. Keys also load one row at a time,
  so a single row that cannot be unwrapped no longer leaves the deployment with no keys at all, and a
  row wrapped by a key-encrypting key this process does not hold is skipped by name. The published JWK is
  built from the verified key and the row's own `kid`, not copied from storage, and the `keys:decode` CLI now
  loads keys through the same function: it had its own weaker copy that also ignored `not_after`, so it
  could accept a token the service refused.
- **The OpenAPI document states the real version** when the service is started as the image starts it. It
  said 0.1.0.
- **A provisioning that failed partway can be finished by repeating the request.** The same slug and name
  resume it and answer 201. It used to leave the tenant in `provisioning` for good: every retry was a 409,
  and the slug stayed unusable until someone edited the registry by hand. A request that arrives while
  another is provisioning the same slug now gets `409 TENANT_PROVISIONING_IN_PROGRESS`, and
  `tenant.provisioned` carries `resumed: "true"` when it finished an earlier request's work. A retry never
  adopts a database it did not build: one marked for another tenant, or holding the tenant schema with no
  marker, is refused and left untouched, since it may hold another tenant's users and audit log.
  docs/operations.md has the recovery runbook.
- **The body-size limit has evidence.** The "Request-level DoS limits (timeouts, body size)" row had none
  for its second half; the smoke suite now tests the boundary in raw bytes: exactly `BODY_LIMIT_BYTES`
  passes the limit and one byte more gets 413.
- **Two HIPAA citations were missing.** Password storage now cites 164.308(a)(5)(ii)(D), Password
  management, and login throttling 164.308(a)(5)(ii)(C), Log-in monitoring. Both are procedural
  specifications the kit supports rather than satisfies. The old text said HIPAA names no password
  safeguard, which the regulation contradicts.
- **Key revocation is described as what it does.** It removes the wrapped material from the live row.
  Copies in old row versions, WAL, replicas and backups remain, still wrapped by the KEK, until they age
  out; docs/key-management.md says what that means where a standard requires key destruction.
- **The prerequisite is pnpm 11**, installed by `corepack enable`, not pnpm 9. A pnpm older than 10.5 does not
  read `pnpm-workspace.yaml` and installs without the security overrides.
- **`scripts/clean-test-tenants.sh` no longer lists a real tenant as a test one.** Its LIKE patterns left `_`
  unescaped, and `_` matches any one character, so `tenant_smoke_%` also matched `tenant_smokeshop`, the
  database of a tenant called smokeshop. The drop step's own check skipped it, but the listing reported it
  and the script then exited with an error.

### Dependencies

- **Security releases taken:** fastify 5.12.5, @fastify/static 10.1.4, and NestJS 12.1.1, whose adapter fixes
  a path-scoped middleware bypass and brings in @fastify/middie 9.3.4. None was reachable as configured,
  and SECURITY.md records why for each. Override floors for fast-uri, js-yaml, brace-expansion and
  find-my-way now sit at the versions actually resolved.
- **dotenv 18**, a major. It drops `-r dotenv/config` preloading and `.env.vault` support. The kit uses neither;
  a project built on it that does needs `dotenv run -- <command>` instead.
- **2026-10-16 pass:** fastify 5.12.7, a security release for
  [GHSA-389g-gv7q-r4x8](https://github.com/fastify/fastify/security/advisories/GHSA-389g-gv7q-r4x8) (low),
  which the kit does not reach because it declares no `propertyNames` header schema. `source-map-js` 1.2.2
  through a new `source-map-js@1` override, for
  [GHSA-68fv-2mgg-jv7q](https://github.com/advisories/GHSA-68fv-2mgg-jv7q) (high, dev-only, via the
  coverage tooling). Patch and minor releases of NestJS (12.1.3), pg, dotenv, zod, @fastify/static, ESLint,
  Prettier and typescript-eslint, and new pins for the Node base image, setup-node, upload-artifact and
  CodeQL.
- **2026-12-01 pass:** clears an advisory gate that had been red since 2026-10-26, on `cross-spawn` 7.1.2,
  `vite` 8.4.0 and `effect` 3.22.5, all build and test tooling, the last two through new overrides. Takes
  NestJS 12.6.3 rather than 12.2.0, because the fix for an adapter crash
  ([GHSA-h94v-c5rc-3pxm](https://github.com/nestjs/nest/security/advisories/GHSA-h94v-c5rc-3pxm), high) is
  in 12.5.0, and with it @fastify/middie 9.3.10 through a new override, fastify 5.12.8, find-my-way 9.10.2,
  @fastify/static 10.1.12 and fast-uri 4.2.4 and 3.1.9. Those cover path-scoped middleware bypasses (one
  critical), denial of service and disclosure advisories, none reachable as configured; SECURITY.md records
  why for each. One edge response changes: a request target that does not start with `/` is now a 400, not
  a 404. Also Prisma 7.10.1, @nestjs/swagger 12.1.3, vitest 4.1.12, minor releases of ESLint, Prettier,
  typescript-eslint, jose, argon2 and dotenv, and new pins for pnpm/action-setup, dependency-review-action
  and CodeQL.

### Build and CI

- **The base image is pinned by digest**, with its tag kept for reading, and a `docker` entry in
  `.github/dependabot.yml` proposes each new digest as a pull request, so a rebuild cannot pick up a
  different base image without review.
- **No checkout leaves the job token in `.git/config`** (`persist-credentials: false` on each), and the
  Dependabot auto-merge workflow, whose `pull_request_target` trigger runs with a write token, passes pull
  request metadata to its shell through `env:` rather than writing it into the script.

### Verification

347 unit tests, a 100-check end-to-end suite, the provisioning probe's 12 checks, `pnpm verify:claims`
reporting 61 evidence items across the nine Implemented rows, and the container image built and booted in
CI on every push.

## v0.2.0

The first tagged release. v0.1 existed as a milestone and was never tagged, so the versions in
`package.json` moved 0.1.0 to 0.2.0 with this release rather than at the point the milestone was
finished; the README said as much while that was true.

Sixteen mapped controls, of which **nine are implemented**, three partial, two not implemented, and two
deliberately outside this repository.

### Added

- **Append-only, hash-chained audit log.** One independent chain per database, plus a separate
  control-plane chain in the master, because audit records about a tenant's users are that tenant's data
  and Postgres advisory locks are per-database so a chain spanning tenants could not be serialised at
  all. Enforcement is in the database rather than the application: row triggers refusing UPDATE and
  DELETE, a statement trigger refusing TRUNCATE (row triggers never fire for TRUNCATE), REVOKE of those
  privileges, and CHECK constraints pinning the hash widths and metadata shape. `UNIQUE(prev_hash)` makes
  a fork impossible rather than unlikely.
- **A restricted database role** (`packages/db/sql/restricted-role.sql`) that turns the REVOKE layer from
  documentation of intent into an enforced boundary: UPDATE, DELETE and TRUNCATE on `audit_events` then
  fail with SQLSTATE 42501 before the trigger is consulted. It cannot provision tenants, and the reason
  is a genuine conflict rather than an oversight; see [deployment](docs/deployment.md#the-restricted-role).
- **A container image**, with separate `runtime` and `migrator` targets so the container that serves
  traffic does not also carry the tool that can rewrite the schema.
- **Rate limiting and login throttling** on Redis, evaluated atomically in a Lua sliding window. Fails
  open on request tiers for availability and loudly reports when it does.
- **Request-level denial-of-service limits**: request timeout, body size cap, connection timeout, and a
  keep-alive bound.
- **An authenticated control plane.** Tenant provisioning requires a bearer credential, and the limiter
  runs before authentication so a rejected call is still counted.
- **A key registry with rotation and a published JWKS.** Keys live wrapped in `config_keys`, indexed by
  `kid`, with a pending/active/retiring/revoked lifecycle enforced by database constraints rather than
  application code. `/.well-known/jwks.json` publishes the public halves only.
- **`pnpm verify:claims` and `pnpm verify:coverage`.** The first reproduces the evidence behind every
  Implemented control and reports it grouped by control with its HIPAA, PCI-DSS and SOC 2 citation. The
  second fails CI if a row is marked Implemented without registered evidence, which makes the project's
  anti-overclaim rule enforced rather than remembered.
- **Operator probes**: `audit:verify` walks a chain and reports the first break, `audit:immutability`
  attacks the enforcement and requires each attempt to be refused, `audit:contention` fires concurrent
  appends and asserts the chain cannot fork, `smoke:slowloris` proves the request timeout with a raw
  socket.
- **Sixteen documentation pages** under [docs/](docs/README.md), plus an error catalogue every
  `problem+json` `type` URI resolves into.
- **Supply-chain gates in CI**: CodeQL, gitleaks over full history, dependency review, `pnpm audit` as a
  build-failing gate, and every GitHub Action pinned to a full commit SHA rather than a movable tag.

### Changed

- **Access tokens are nested JWTs**, signed with ES256 then encrypted (A256KW + A256GCM), replacing
  HS256. A symmetric signature means anything able to verify is also able to mint, so handing a second
  service the verification key handed it the power to forge roles for any tenant. **Breaking** for anyone
  who had integrated against the previous token format.
- **`typ` is `crbk-at+jwt`**, not `at+jwt`: RFC 9068 makes the latter an assertion of conformance to a
  profile this kit does not meet.
- **The cross-tenant check moved inside `AccessTokenGuard`**, in the same step as authentication, so it
  cannot be omitted from a guard chain. It fails closed.
- **`ioredis` 6** speaks RESP3 by default, which **raises the minimum Redis version to 6**. Pass
  `protocol: 2` for older servers, including ElastiCache on Redis 5.
- Postgres and Redis moved off their default host ports in `docker-compose.yml` (55432 and 56379), so a
  first run does not collide with an existing local instance.

### Fixed

- Three unauthenticated or unbounded paths closed, and the OpenAPI document made to describe the API as
  it actually behaves, envelope included.
- A token retry that disguised a server fault as a 401.
- Several documentation and mapping overclaims, in both directions. The pitch once named four headline
  capabilities when three did not exist; the README later understated the same work. Both are the same
  drift, and the coverage gate above exists so the next one fails a build instead of shipping.

### Known gaps

Stated because a compliance kit that hides its gaps is worse than no kit. Full list under
[Status](README.md#status); the ones most likely to matter:

- Audit appends are inline and **fail open**, so an append failure means the action happened unrecorded.
- The audit head hash is **anchored nowhere**, so a rewrite by someone with write access who recomputes
  every hash forward produces a chain that verifies.
- The **key-encrypting key is in configuration**. No KMS or HSM adapter is written; `KeyProvider` is the
  seam for one.
- **No MFA or passkeys.** Login throttling is not a substitute.
- **TLS terminates upstream.** The kit speaks plain HTTP.
- Permissions are baked into the token at login, so revocation waits for expiry.
- Existing tenant databases are never migrated; only newly provisioned ones get the current DDL.

### Verification

Every claim above is checkable on your own machine: 267 unit tests, a 92-check end-to-end suite against
real Postgres and Redis, and `pnpm verify:claims` reporting 51 evidence items across the nine Implemented
rows. CI runs all of it on every commit.
