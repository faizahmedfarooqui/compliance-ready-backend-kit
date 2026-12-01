# Rate limiting

Two distinct controls on Redis, the one setting with no safe default, and what happens when Redis is down.

## Two controls, not one

**Request rate limiting** bounds how many requests a client may make. Global, applied by
`RateLimitGuard`, with per-route overrides.

**Login throttling** bounds how many *failed* authentication attempts an account or a source address may
accumulate. Separate counter, separate window, separate purpose.

They are easy to conflate and they defend different things. A rate limit protects the service from load. A
login throttle protects an account from guessing, and the difference shows up in the details: the throttle
counts only failures, clears on success, and keys on the account as well as the address.

## Request rate limiting

`RateLimitGuard` is registered **globally and first**, before anything that touches the database. An
unauthenticated flood should be rejected by the cheapest check available, not after a tenant lookup.

The smoke test asserts this directly: a request rejected by the control-plane guard must **also** carry
rate-limit headers. If the limiter ran after authentication, an attacker could make unlimited
unauthenticated attempts as long as each one failed.

Defaults are 100 requests per 60 seconds per client. Override per route:

```ts
@Post("login")
@RateLimit({ limit: 20, windowMs: 60_000 })
async login(...) {}
```

Current per-route limits:

| Route | Limit |
| --- | --- |
| `POST /api/auth/login` | 20 per minute |
| `POST /api/auth/register` | 10 per minute |
| `POST /api/tenants` | 30 per hour |
| everything else | 100 per minute |
| `GET /api/health` | never throttled |

**`GET /api/health` is exempt on purpose.** A 429'd liveness probe gets your container killed in the
middle of an incident, turning a load spike into an outage.

### Response headers

`x-ratelimit-limit` and `x-ratelimit-remaining` on every response, and `Retry-After` on a 429.

The kit uses the `X-RateLimit-*` names rather than the newer `RateLimit` and `RateLimit-Policy` fields
from the IETF draft, because the draft is not a published standard and the `X-` names are what clients
actually parse today.

`Retry-After` is rounded **up** to a whole second and floored at 1. RFC 9110 §10.2.3 defines
`delay-seconds` as a non-negative integer, so `Retry-After: 0.4` is malformed, and a rounded-down `0`
tells a client to retry immediately, which is the opposite of the intended message.

A 429 body deliberately does not say which limit was hit or how many attempts remain. On the login route
that would confirm to an attacker that an account exists and is worth continuing against.

## The sliding window is one Lua script

The store is written directly against node-redis with Lua rather than using a community adapter. Both
existing Redis adapters for `@nestjs/throttler` deep-import `@nestjs/throttler/dist/...`, which only
resolves because that package ships no `exports` field, so they break on any internal reorganisation.

**Atomicity is the entire point of using a script.** The operation is a read-modify-write: check the
count, then record the attempt. Done as a `GET` then a `SET` from the application, two concurrent requests
both read the old count and both proceed, so the limiter **undercounts exactly during a burst**, which is
to say exactly during an attack. A Lua script runs atomically on the Redis server, so the check and the
record cannot interleave.

The implementation is a sorted set per key: `ZREMRANGEBYSCORE` drops entries older than the window,
`ZCARD` counts what remains, and `ZADD` records the attempt only if it was allowed.

Two details worth knowing:

- **A rejected attempt is not recorded.** No `ZADD` on the reject path, so hammering an already-throttled
  key does not extend the window. Ten failures cost ten members, however many requests follow.
- **Member ids must be unique per process.** A sorted set is keyed by its member, so `ZADD` on an existing
  member *updates its score* rather than adding a second entry. Colliding member ids across processes
  therefore silently undercounted, which was a real bug: two pods generating the same id meant two
  requests counted as one.

Redis replicates script **effects** rather than the script itself, so a replica cannot diverge by
evaluating its own view of the window.

## `TRUST_PROXY`: the one setting with no safe default

This setting decides whether rate limiting works at all. It is a **list of the proxies allowed to tell the
service the client's address**: IP addresses, CIDR blocks, or the names `loopback`, `linklocal` and
`uniquelocal`, comma separated.

```bash
TRUST_PROXY=10.0.0.0/8        # the subnet your load balancers live in
TRUST_PROXY=uniquelocal       # every private range: 10/8, 172.16/12, 192.168/16, fc00::/7
```

`X-Forwarded-For` is a list built up hop by hop, and its **leftmost entry is whatever the client wrote**. A
proxy that appends (AWS ALB does by default) adds the real address on the right and passes the rest
through. Fastify walks the list from the right, skips every address you trust, and the first one you do
not trust is the client. So the right answer depends on naming your proxies, not on a yes or no.

| Setting | Deployment | Result |
| --- | --- | --- |
| empty (default) | behind a load balancer | every request appears to come from the balancer, so all traffic shares one bucket and the first busy client rate-limits everybody |
| your proxies' range | behind those proxies | the real client address, even when the client forges the header |
| your proxies' range | a client connects directly | the socket address; a client that is not a trusted proxy is never asked |

The default trusts nothing because that failure is **loud**: everyone gets 429s and you notice within
minutes.

**This used to be a boolean, and `true` was wrong in more deployments than this page said.** It trusts
every address in the header, so the walk from the right ends at the leftmost entry, the client's own. That
is spoofable with no proxy in front, and **equally spoofable behind a proxy that appends**, which is the
deployment it was meant for. Any caller could pick its own bucket, defeating the request limits and the
login throttle's address counter; the account counter never depended on the address. `true`, `1` and other
hop counts are now refused at boot with that explanation, rather than quietly reinterpreted. Hop counts are
refused because one cannot tell a proxy from a client connecting directly, and Fastify 5.12.7 disables
that form for the same reason. `false` is still accepted and still means trust nothing.

The setting is handed to Fastify rather than parsed in the guard, deliberately: picking the right element
of the list is the part everyone gets wrong, and a naive `split(",")[0]` hands every caller a fresh bucket.

`services/auth/src/ratelimit/trust-proxy.spec.ts` proves each row above through real Fastify, with a forged
header behind an appending balancer, and starts by showing that the old `true` returns the forged address,
so the passing cases are evidence rather than a harness that never sees a spoof.

### IPv6 clients are counted by /64

Every per-address limit (the client-wide budget, the per-route budgets, and the login throttle's address
counter) keys an IPv6 client on its **/64 prefix**, not its full address. One host is routinely handed a
whole /64, so the last 64 bits cost an attacker nothing to rotate: keyed on the full address, each request
could arrive from a fresh address with a fresh budget, and the address counter meant to stop password
spraying would never fill. An IPv4-mapped address (`::ffff:203.0.113.7`) counts as its IPv4 form. This
only arises behind a proxy with `TRUST_PROXY` set, since the service itself listens on IPv4, and that is
the production shape. The trade is that clients sharing one /64 share a budget. Audit events still record
the full address.

## Login throttling is a different control

Counted on **failure only** and **cleared on success**, per account and per source address. Ten failures
in fifteen minutes by default.

Counting only failures and clearing on success means an ordinary user who mistypes twice and then succeeds
is never nearer a limit. That is what makes the limit tight enough to matter without generating support
tickets.

Keying on **both** the account and the address matters: account-only lets an attacker spread guesses
across many accounts from one host, and address-only lets a distributed attacker hammer one account.

This follows NIST SP 800-63B-4 §3.2.2, which requires limiting consecutive failed attempts, treats 100 as
an upper bound rather than a target, prefers escalating delay over hard lockout, and requires resetting the
counter on success. The kit's ten is well inside that.

A throttled login is recorded to the tenant's audit chain, so repeated throttling is visible rather than
merely rate-limited.

## When Redis is unreachable

The two tiers answer differently, on purpose.

**The login throttle fails closed, always.** If either of its counters cannot be read, the attempt is
refused before any password work: a 429 with `Retry-After: 1`, an error-level log line saying the
throttle refused because it could not count, and an `auth.login.throttled` audit event with
`reason: throttle_unavailable` (as against `limit_exceeded` for real guessing). Logging in is unavailable
for the length of the outage; every other route, and every token already issued, keeps working.
`RATE_LIMIT_FAIL_OPEN` does not change this. An attempt nobody counted is unlimited guessing, which NIST
SP 800-63B-4 §3.2.2 requires a verifier to prevent, and the throttle is the only thing preventing it.

**The request tiers** follow `RATE_LIMIT_FAIL_OPEN`, defaulting to **true**: serve the request.

This is a real trade, not an oversight. Failing closed here turns a Redis blip into a total outage of the
whole API, which is a larger incident than the one being prevented. Failing open means that during a Redis
outage the request tiers limit nothing (the login throttle still refuses, as above).

Because that is the worse compliance outcome of the two, the degradation is made **loud**:

- Every occurrence is logged at error level.
- The response carries `x-ratelimit-degraded: true`.
- The `x-ratelimit-*` budget headers are **omitted** rather than filled with a made-up number. Sending a
  limit and remaining count when nothing was checked tells a client a budget was verified when it was not.

Set it to `false` where unmetered access is the greater risk, and accept that Redis then becomes a hard
dependency for serving traffic.

**The general rule the kit follows:** fail open on request tiers for availability, fail closed on auth
tiers, and make the degradation loud either way. A limiter that silently stops limiting is the worst
possible outcome for a control you are claiming.

## Verifying it

`pnpm smoke` asserts a 429 arrives, that `Retry-After` is present and well-formed, that the limiter runs
before authentication, and that `/api/health` is exempt.

A unit test proves the non-vacuity of the atomicity claim by implementing the **naive** GET-then-SET
limiter in the test and asserting that it over-admits. Without that, a passing test of the real limiter
would not tell you the Lua script was doing anything.

The login throttle's fail-closed answer is pinned the same way: the tests script an unreadable counter
that the store reports as **allowed**, which is what it really returns during an outage, and require a
refusal for each counter. Remove the check and all three fail.

## Known limitations

- **Request-level DoS limits are separate** and cover a different attack. See
  [configuration](configuration.md#request-level-denial-of-service-limits) and
  `pnpm smoke:slowloris`.
- **Network-layer DoS protection is not in scope.** COMPLIANCE.md marks that row Not implemented here: it
  belongs to a CDN or WAF in front of the service.
- **No per-tenant quotas.** Limits are per client, not per tenant.
- **No distributed coordination beyond Redis.** One Redis is a single point of failure for the control, and
  `RATE_LIMIT_FAIL_OPEN` is how that is handled rather than solved.

## Control mapping

Rate limiting and login throttling map to PCI-DSS Req 8 (8.3.4, marked unverified) and SOC 2 CC6.6, with
no direct HIPAA technical safeguard: HIPAA handles availability through the contingency-planning
administrative safeguards rather than a technical control. Marked Implemented. Request-level DoS limits
map to SOC 2 CC6.6, also Implemented. See [COMPLIANCE.md](../COMPLIANCE.md).
