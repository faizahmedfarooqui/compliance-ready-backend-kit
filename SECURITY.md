# Security policy

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub's [Report a
vulnerability](https://github.com/faizahmedfarooqui/compliance-ready-backend-kit/security/advisories/new)
form, which opens a private advisory visible only to the maintainers. If that is
unavailable to you, email **faizz.af@gmail.com** with `SECURITY` in the subject line.

Useful things to include, as far as you have them:

- the affected version or commit
- what an attacker gains, and what access they need to start
- steps to reproduce, ideally against the local `docker compose` setup
- whether you are willing to be credited, and under what name

### What to expect

This project is maintained by one person as open source, so please read these as
good-faith intentions rather than a contractual SLA:

| Stage | Target |
| --- | --- |
| Acknowledgement | within 3 working days |
| Initial assessment | within 10 working days |
| Fix or documented mitigation for a confirmed high-severity issue | within 30 days |

You will get a straight answer either way, including "this is a known gap, here is where
it is written down" or "this is out of scope, here is why". Reporters are credited in the
release notes unless they ask not to be.

Please give a reasonable window for a fix before publishing. There is no bug bounty.

## Scope

In scope: anything in this repository. The findings most worth reporting are those that
break the properties the kit actually claims:

- **Cross-tenant access** of any kind: reading, writing, or acting inside a tenant you
  hold no account in. This is the kit's central claim and its most serious failure mode.
- Authentication bypass, token forgery, or accepting a token outside its intended tenant.
- Privilege escalation, including any path to a permission the caller was not granted.
- SQL injection, particularly around identifier interpolation in tenant provisioning.
- Secret disclosure through logs, error responses, or committed files.
- Dependency vulnerabilities that are actually reachable from this code.
- Anything that gets an access token accepted when it should not be: a forged or replayed
  nested JWT, a token accepted without its inner signature being verified, algorithm or
  `cty` confusion between the JWE and JWS layers, or a token from one tenant accepted by
  another.

Out of scope:

- The **known gaps documented in the README's Status section**. They are deliberate and
  disclosed, so a report that `POST /api/tenants` is unauthenticated tells us nothing new.
  A way to exploit one of them that the README does not anticipate is very much in scope.
- Findings that depend on the deliberately insecure local defaults: the `postgres/postgres`
  credentials in `docker-compose.yml`, and the `KEY_ENCRYPTION_KEY` placeholder in
  `.env.example` and `.github/workflows/ci.yml`, exist for local development and CI. They are
  committed on purpose, are therefore public, and are labelled as such. The token signing and
  encryption keys are **not** among them: those are generated per deployment by
  `pnpm keys:init` and stored wrapped in `config_keys`, so there is no committed value to find.
- Missing hardening in example or documentation code, absent a concrete exploit.
- Vulnerabilities in Node, Postgres, Redis, NestJS, or Prisma themselves. Report those
  upstream; tell us if this kit's usage makes one materially worse.
- Reports produced by running a scanner and pasting its output, with no analysis of
  whether the finding is reachable here.

## Dependency advisories, and the ones we accept

CI runs `pnpm audit --audit-level=high` as a **gate**, not a report, plus CodeQL, gitleaks over
full history, and dependency review on pull requests. See
[.github/workflows/security.yml](.github/workflows/security.yml).

Two things about that gate are deliberate.

**It is allowed to fail the build.** A check that cannot fail is theatre, and this is one of the
rows COMPLIANCE.md marks as a real control. When an advisory appears, fix it or record an exception
here. Do not lower the threshold.

**Settings live in `pnpm-workspace.yaml`, not `package.json`.** pnpm 11 stopped reading the
`pnpm` field in `package.json`, and it warns rather than erroring, so an unmigrated `overrides`
block silently stops pinning anything. If you are looking for these settings and cannot find
them, that is why.

**Exceptions are documented, not silent.** Suppressing an advisory without saying why is
indistinguishable from not noticing it. Every entry in `auditConfig.ignoreGhsas` (in `pnpm-workspace.yaml`) must have a
matching entry below, with the reasoning and what would make us revisit it.

### Accepted advisories

**None, as of 2026-09-30.** When one is needed, add a row here giving the advisory, the package and
version, why it is accepted, and what would make us revisit it, and add its id to `ignoreGhsas`.

The last entry was [GHSA-mh99-v99m-4gvg](https://github.com/advisories/GHSA-mh99-v99m-4gvg), denial
of service via unbounded expansion in `brace-expansion`, accepted because the fix existed only in 5.0.8
while 1.1.16 was the newest 1.x release. Its own revisit condition ("a patched 1.x or 2.x is published")
then came true without anyone noticing: the advisory lists 1.1.17 as patched, and the 1.x floor has
been 1.1.18 since 2026-08-06. It was removed from `ignoreGhsas` on 2026-09-30 rather than left in
place, because an exception that outlives its reason stops recording a decision and starts hiding a
regression: anything that pulled a vulnerable 1.x back into the tree would have passed the gate.

### Fixed rather than accepted

For the record, because it shows the gate working: the first run flagged
[GHSA-c96f-x56v-gq3h](https://github.com/advisories/GHSA-c96f-x56v-gq3h), an HTTP/2 denial of
service in `find-my-way` at or below 9.6.0 — the router underneath Fastify, squarely in the
production path. `fastify` itself allows `^9.6.0` and so would take the fix, but
`@nestjs/platform-fastify` pins `9.6.0` exactly. Resolved with an `overrides` entry scoped to
the 9.x line (`"find-my-way@9": "^9.7.0"`), which leaves an unrelated 8.x consumer in the tooling
alone. Verified by confirming both `fastify` and `@nestjs/platform-fastify` now resolve 9.7.0.

Adding OpenAPI documentation in v0.2 flagged a second one:
[GHSA-pm4m-ph32-ghv5](https://github.com/advisories/GHSA-pm4m-ph32-ghv5), exponential parsing time in
`js-yaml` flow collections, reachable through `@nestjs/swagger`. Fixed the same way, with
`"js-yaml@5": "^5.2.2"` scoped to the 5.x line, which at the time left the unrelated 4.x consumer in
the tooling alone, and verified by resolving 5.2.2 and confirming `/docs/openapi.yaml` still renders.

Worth noting what the exposure actually was, because "high" and "exposed" are not the same thing: the
advisory is about PARSING adversarial YAML, and this service only ever SERIALISES its own OpenAPI
document. There was no path by which a caller's input reached the parser. It was still fixed rather
than annotated, because an accurate dependency inventory is worth more than an argument, and the next
person to add a YAML-parsing feature should inherit a patched version rather than that argument.

The weekly pass on 2026-08-10 came back for the 4.x consumer that the `js-yaml@5` override had left
alone: [GHSA-5p4m-2wfm-xmqj](https://github.com/advisories/GHSA-5p4m-2wfm-xmqj), quadratic CPU
consumption resolving the `!!omap` tag, covering `>=4.0.0 <4.3.1`. It arrives through `@nestjs/cli`,
`fork-ts-checker-webpack-plugin` and `cosmiconfig`, so like `brace-expansion` it is build-time tooling
rather than the request path. Fixed with `"js-yaml@4": "^4.3.1"` on the same reasoning as the
paragraph above, and for one more: the audit gate does not grade on reachability, and teaching it to
would mean deciding, every week and by hand, which advisories are allowed to stay red.

The pass on 2026-08-21 flagged
[GHSA-ggr8-5vv4-36mx](https://github.com/advisories/GHSA-ggr8-5vv4-36mx), stack exhaustion
(CWE-674) in `deepmerge-ts` below 8.0.0: `deepmerge()` recurses until
`RangeError: Maximum call stack size exceeded` when both inputs carry self-references at the same
property path. It reaches us through a single dependency chain,
`prisma@7.9.1 > @prisma/config@7.9.1 > deepmerge-ts@7.1.5`, which appears more than once in the tree
because `@prisma/client` depends on `prisma` as well. One chain, several entry points into it, no
second route.

**There was nothing upstream to wait for.** `prisma@7.9.1` was the current release and its
`@prisma/config` still pinned `deepmerge-ts` at 7.1.5, so the choice was an override or an entry in
the accepted table above. Fixed with `"deepmerge-ts@7": "^8.0.1"`, scoped to the vulnerable major so
it stops rewriting anything the day Prisma moves to 8 on its own.

The exposure was low, and lower than the other build-time cases: `@prisma/config` merges **this
repository's own** Prisma configuration, so the merged input is authored here rather than supplied by
anyone, and no request path reaches it. As with `js-yaml`, that is an argument for not panicking and
not an argument for annotating it. Removing the vulnerable version keeps the inventory accurate, and
a suppression entry would have left the dependency row of COMPLIANCE.md resting on a footnote.

Crossing a major version needed checking rather than assuming, since 8.0.0 is a breaking release of a
package this repo never calls directly. Verified by resolution and by exercising the only consumer:
`pnpm why deepmerge-ts -r` reports 8.0.1 for every consumer and
`grep -oE 'deepmerge-ts@[0-9]+\.[0-9]+\.[0-9]+' pnpm-lock.yaml | sort -u` yields exactly one
version (the looser `[0-9.]+` also matches the `deepmerge-ts@7` override key, so it reports two), `pnpm audit`
reports no known vulnerabilities, and `pnpm test`, `pnpm typecheck`, `pnpm lint`, `pnpm format:check` and
`pnpm build` all pass, and `prisma -v` still reports 7.9.1 with a resolving schema engine. **Revisit
when** `@prisma/config` declares `deepmerge-ts` 8 or later, at which point this entry and its override
should be deleted rather than left to rewrite a version nobody asks for.

The 2026-09-16 pass came back with eleven findings across seven advisories, and the shape of it
is the reason for the warning at the end of this section.

`fast-uri` ([GHSA-5jgf-p345-68v8](https://github.com/advisories/GHSA-5jgf-p345-68v8),
[GHSA-f65p-4m7j-42xc](https://github.com/advisories/GHSA-f65p-4m7j-42xc),
[GHSA-fph4-wmhf-6fwf](https://github.com/advisories/GHSA-fph4-wmhf-6fwf),
[GHSA-jqff-g426-hqxp](https://github.com/advisories/GHSA-jqff-g426-hqxp), patched `>=4.1.3` and
`>=3.1.6`) and `js-yaml`
([GHSA-2883-xcg3-v3hh](https://github.com/advisories/GHSA-2883-xcg3-v3hh), patched `>=4.3.2`)
were both **already overridden here**, and both were sitting at exactly their floor: 4.1.2
against an `^4.1.2` override, 3.1.5 against `^3.1.5`, 4.3.1 against `^4.3.1`. Dependabot cannot
fix these, because it does not manage this file, and a caret range is satisfied by its own floor
so `--frozen-lockfile` never drifts upward. **An override silently becomes a ceiling the moment
its floor goes vulnerable.** Fixed by raising all three floors to the patched versions, which
resolved 4.1.5, 3.1.8 and 4.3.2.

`mysql2` ([GHSA-3f6p-5ww8-9rcr](https://github.com/advisories/GHSA-3f6p-5ww8-9rcr),
[GHSA-rgwj-5xj2-c3m3](https://github.com/advisories/GHSA-rgwj-5xj2-c3m3), patched `>=3.23.1`) was
new: no override, reaching us at 3.15.3 only through Prisma's MySQL support. This repo uses
`@prisma/adapter-pg` and every schema declares `provider = "postgresql"`, so **that code path is
never executed here**. Fixed anyway with `mysql2@3: ^3.24.4`, on the same reasoning as `js-yaml`
above: an accurate dependency inventory is worth more than an argument about reachability, and
the next person to add a MySQL adapter should inherit a patched version rather than that argument.

The 2026-09-30 pass came back with nine findings across six advisories, all published on
2026-09-29, the day after the last green scheduled run. Nothing on our side had changed.

`fast-uri` ([GHSA-hrr3-gc8f-f4qj](https://github.com/advisories/GHSA-hrr3-gc8f-f4qj),
[GHSA-jvvf-x445-j334](https://github.com/advisories/GHSA-jvvf-x445-j334), patched `>=4.1.5`, and
`>=3.1.8` for the first) is in the production path, since Fastify's validation and serialisation both
run through it. The 3.x line was already on 3.1.8. The 4.x line was on 4.1.4, and should not have
been: the 2026-09-16 pass above had resolved 4.1.5, then Dependabot's grouped update #55, merged the
same day, regenerated the lockfile and moved it back to 4.1.4. The `^4.1.3` floor permitted that, no
advisory covered 4.1.4 yet, and nothing looks for a downgrade, so nothing noticed.

`js-yaml` ([GHSA-r3ph-w7gj-g6xm](https://github.com/advisories/GHSA-r3ph-w7gj-g6xm), patched `>=5.4.1`)
was the override working backwards. `@nestjs/swagger` 12.0.1 declares `js-yaml` 5.4.1 exactly, which
is the patched version, and the `^5.2.2` override rewrote that into a range the locked 5.3.0 already
satisfied. Without the override we would not have been exposed at all. `find-my-way` had the same
shape with no advisory attached: `@nestjs/platform-fastify` declares 9.9.0, the `^9.7.0` override held
it at 9.7.0, and two copies of the router shipped, 9.9.0 under Fastify and 9.7.0 under the adapter.

`brace-expansion` ([GHSA-qhr7-859c-m2p7](https://github.com/advisories/GHSA-qhr7-859c-m2p7) and
[GHSA-6j4f-fj2g-mc7p](https://github.com/advisories/GHSA-6j4f-fj2g-mc7p), both high, and
[GHSA-q2hr-2g5m-vwhr](https://github.com/advisories/GHSA-q2hr-2g5m-vwhr); `>=1.1.21` and `>=5.0.12`
are patched for all three) reaches us only through ESLint and the Nest CLI, and was fixed on the same
reasoning as `mysql2`.

The same pass read the request-path packages' own repository advisories, which the gate cannot see,
and found two more affecting `main` that are in neither the global database nor `pnpm audit`'s output:
[GHSA-9c5c-9qcx-q35q](https://github.com/nestjs/nest/security/advisories/GHSA-9c5c-9qcx-q35q) (high,
2026-09-15), a path-scoped middleware bypass through absolute-form request targets in
`@nestjs/platform-fastify` `>=12.0.0 <12.0.2`, and
[GHSA-r799-r9gc-m956](https://github.com/fastify/fastify-static/security/advisories/GHSA-r799-r9gc-m956)
(moderate, 2026-09-17), a route guard and `allowedPath` bypass on case-insensitive filesystems in
`@fastify/static` below 10.1.4. Neither is reachable here as configured: the service applies no
path-scoped middleware at all, since authentication and authorization are guards, and `@fastify/static`
is used only by `@nestjs/swagger`, which registers it over the public `swagger-ui-dist` assets with no
`allowedPath` and no route guard, so the case-folding bypass has no restriction to get around. It is
served by default, since `API_DOCS_ENABLED` defaults to on; turning it off in production, as
[configuration](docs/configuration.md) recommends, removes it from the request path entirely.
Both are fixed by the Nest 12.1.1 and `@fastify/static` 10.1.5 updates taken in the same change.
Nest 12.1.1 also brings in a runtime dependency that 12.0.1 did not have, `@fastify/middie`, which
the adapter registers on every request; it arrives at 9.3.4, the release that fixes its own half of
the same bug ([GHSA-hx87-8wv7-pjv8](https://github.com/fastify/middie/security/advisories/GHSA-hx87-8wv7-pjv8),
critical), and it has had three critical advisories this year, so it is on the list of repositories
the dependency pass now reads directly.

**Fixed by setting every floor to the version that resolution produced and the suites were run
against, not to the lowest version an advisory calls patched**: `fast-uri@4` 4.2.1, `fast-uri@3`
3.1.8, `js-yaml@5` 5.4.2 (what `@nestjs/swagger` 12.0.2 itself declares), `brace-expansion@1` 1.1.21,
`brace-expansion@5` 5.0.12, `find-my-way@9` 9.9.0 (what the adapter declares), `fastify@5` 5.12.5, and
`deepmerge-ts@7` 8.0.2, which had the same slack as `fast-uri` without yet having been caught by it.
`fast-uri` 4.2.0 and 4.2.1 are bug-fix releases from the Fastify maintainers, inside the `^4.0.0` that
Fastify declares, and a fresh install of Fastify resolves them anyway. Verified by resolution (one
version per overridden major), `pnpm audit` reporting no known vulnerabilities with `ignoreGhsas`
empty, and at runtime: the 92-check smoke suite, the slowloris probe, both audit probes against the
master chain and a freshly provisioned tenant, and the API docs UI served through `@fastify/static`.

**The operational lesson, now learned three ways.** Raising a dependency is not enough when that
dependency is overridden; the override is the real version. After any advisory on an overridden
package, raise the floor here and confirm by resolution, not by the `package.json` entry. Set the floor
to the version resolution produced, because a floor below it lets the next lockfile rewrite slide back
down inside the range without any check noticing. And when a consumer starts declaring a version at or
above the floor by itself, check whether the override is holding it back: `js-yaml` and `find-my-way`
were both pinned below what the packages that use them ask for.

The 2026-10-16 pass found one advisory in the global database and one only in a repository.
[GHSA-68fv-2mgg-jv7q](https://github.com/advisories/GHSA-68fv-2mgg-jv7q) (high, CVE-2026-93749), an
event-loop denial of service through indexed source-map section offsets in `source-map-js` below 1.2.2,
reaches us only as `@vitest/coverage-v8 > magicast > source-map-js` and through Prisma's CLI config
loader, so it runs only in build, test and migration tooling, over this repository's own files, and never in the request path. `magicast` declares
`^1.2.1`, which admits the fix, but a lockfile refresh did not move it, so it is fixed with
`source-map-js@1: ^1.2.2`, the version that resolved. **Revisit when** `magicast` declares 1.2.2 or later,
and delete the override then.
[GHSA-389g-gv7q-r4x8](https://github.com/fastify/fastify/security/advisories/GHSA-389g-gv7q-r4x8) (low,
2026-10-13) was a repository advisory only: Fastify did not lowercase header names held in a
`propertyNames` `enum` or `const`, so a header deny-list written in canonical case never matched. Not
reachable here, since no schema in the kit uses `propertyNames` or `patternProperties` and request
headers are read by guards, not validated by a Fastify schema. Fastify is in the request path, so the
`fastify@5` floor moved to 5.12.7 anyway, the version that resolved.

The 2026-12-01 pass started from a gate that had been red for five weeks. Every scheduled run on `main`
since 2026-10-26 failed `pnpm audit --audit-level=high`, on `vite` alone until `effect` joined it on
2026-11-23, and `cross-spawn` appeared on 2026-12-01; every pull request whose checks ran in that window
failed it too. That is the finding worth more than any single fix here: a gate that stays red for five
weeks is no longer being read. The three advisories behind it are all in tooling.
[GHSA-ghv9-86vm-4v8m](https://github.com/advisories/GHSA-ghv9-86vm-4v8m) (critical), command injection
on Windows when `cross-spawn` below 7.1.0 spawns a batch file, reaches us only through ESLint, which
declares `^7.0.6`, so a targeted lockfile update moved it to 7.1.2 with no override.
[GHSA-587h-7wmj-h5pm](https://github.com/advisories/GHSA-587h-7wmj-h5pm) (high), in the `launch-editor`
code inside `vite` 8.0.0 to 8.1.5, reaches us only through vitest, which resolves `vite` as a peer, and a
peer did not move on a refresh; fixed with `vite@8: ^8.4.0`. **Revisit when** vitest declares a `vite`
floor of 8.1.6 or later. [GHSA-7589-6fvf-x4pw](https://github.com/advisories/GHSA-7589-6fvf-x4pw) (high),
a ReDoS in `effect`'s `Schema.TemplateLiteral` at or below 3.22.0, arrives the way `deepmerge-ts` did:
`@prisma/config` 7.10.1, the current release, pins `effect` at exactly 3.20.0, and it runs only in Prisma's
CLI over this repository's own configuration. Fixed with `effect@3: ^3.22.5`. **Revisit when**
`@prisma/config` declares 3.22.1 or later. `cross-spawn` 7.1.x was two days old when it was taken, so its
publisher was checked against 7.0.6 (the same maintainer), and none of the three new versions runs an
install script.

The gate fails only on high and critical, and it reads only the global database. Below that line, and in
repository advisories, the sweep found more, and this time in the request path. `main` resolved:

- `@fastify/middie` 9.3.5, the version NestJS 12.1.3's adapter pins, affected by four path-scoped
  middleware bypasses:
  [GHSA-gcf6-j9m3-p97x](https://github.com/fastify/middie/security/advisories/GHSA-gcf6-j9m3-p97x)
  (critical), [GHSA-r5h5-r25j-5vhr](https://github.com/fastify/middie/security/advisories/GHSA-r5h5-r25j-5vhr)
  and [GHSA-hfwp-44m5-9364](https://github.com/fastify/middie/security/advisories/GHSA-hfwp-44m5-9364)
  (high), and [GHSA-56jq-34pf-p873](https://github.com/fastify/middie/security/advisories/GHSA-56jq-34pf-p873)
  (moderate).
- `@nestjs/platform-fastify` 12.1.3, affected by
  [GHSA-h94v-c5rc-3pxm](https://github.com/nestjs/nest/security/advisories/GHSA-h94v-c5rc-3pxm) (high,
  fixed in 12.5.0), a process crash through multipart fields parsed as JSON.
- `fastify` 5.12.7, affected by
  [GHSA-3qgw-9275-xf8w](https://github.com/fastify/fastify/security/advisories/GHSA-3qgw-9275-xf8w)
  (moderate), a crash through `handlerTimeout` on streaming responses.
- `@fastify/static` 10.1.6, affected by
  [GHSA-p497-qc9q-9hgx](https://github.com/fastify/fastify-static/security/advisories/GHSA-p497-qc9q-9hgx)
  and [GHSA-7533-p376-8gg5](https://github.com/fastify/fastify-static/security/advisories/GHSA-7533-p376-8gg5)
  (both moderate), a route guard bypass and dotfiles disclosed through directory listing.
- `find-my-way` 9.9.0, affected by
  [GHSA-fcj7-c534-vj7f](https://github.com/delvedor/find-my-way/security/advisories/GHSA-fcj7-c534-vj7f)
  (moderate), a ReDoS that `maxParamLength` does not bound in regex route parameters.
- `fast-uri` 4.2.1 and 3.1.8, sitting at their override floors, affected by
  [GHSA-wjr9-j795-jxcr](https://github.com/advisories/GHSA-wjr9-j795-jxcr) and
  [GHSA-w74x-v6f9-j3xg](https://github.com/advisories/GHSA-w74x-v6f9-j3xg) (moderate) and
  [GHSA-xhq7-xmqj-769h](https://github.com/advisories/GHSA-xhq7-xmqj-769h) and
  [GHSA-333x-w4r6-6crp](https://github.com/advisories/GHSA-333x-w4r6-6crp) (low).

**None is reachable here as configured**, checked against the code rather than assumed. The service
applies no middleware at all, since authentication and authorization are guards; registers no multipart
parser; sets no `handlerTimeout` and returns no streams; declares no regex route parameters and no Fastify
route schema (validation is class-validator DTOs through Nest's pipe, and the `schema` objects under
`src/docs` are OpenAPI documentation); and `@fastify/static` serves only the public `swagger-ui-dist`
assets for `@nestjs/swagger`, with no directory listing and no route guard. All taken anyway, on the same
reasoning as `mysql2`.

**This took NestJS to 12.6.3, not the 12.2.0 that Dependabot's #82 proposed**, because the crash fix is in
12.5.0. The `@nestjs/common`, `@nestjs/core` and `@nestjs/platform-fastify` floors are `^12.6.3`, so a
lockfile rewrite cannot slide back into the affected range. Its adapter pins `fastify` 5.12.8, `find-my-way`
9.10.2 and `@fastify/middie` 9.3.9. The first two are now their overrides' floors, so neither override holds
the adapter back; `find-my-way@9` at `^9.9.0` had been holding it at 9.9.0, the shape `js-yaml` had in the
2026-09-30 pass. The third is inside
[GHSA-4c7f-6888-3vrh](https://github.com/fastify/middie/security/advisories/GHSA-4c7f-6888-3vrh) (high,
`>=9.3.6 <9.3.10`), another mount-path bypass, so `@fastify/middie@9` gets a new override, and it is a tilde,
`~9.3.10`, not a caret: a caret resolves 9.4.0, which changes what `use()` does with its arguments, and the
adapter is tested against 9.3. **Revisit when** `@nestjs/platform-fastify` pins 9.3.10 or later, and delete
it then. The `fast-uri` floors are 4.2.4 and 3.1.9, `services/auth` floors `@fastify/static` at 10.1.12,
and vitest and its coverage plugin are at 4.1.12, which clears
[GHSA-qxg6-89mg-rqv8](https://github.com/advisories/GHSA-qxg6-89mg-rqv8) and
[GHSA-xp26-3454-mjgp](https://github.com/advisories/GHSA-xp26-3454-mjgp) (moderate, test tooling).

The release notes of NestJS 12.2 to 12.6 and `@nestjs/swagger` 12.1 were read before taking them. The
changes that could reach the kit do not: the exception factory never reads a validation error's `target`,
no DTO uses Swagger's `PartialType` or the other mapped types, and nothing asserts the 404 that a request
target not starting with `/` used to get (it is now a 400). Verified by resolution (one version of each
package above, one per major for `fast-uri`), `pnpm audit` reporting no known vulnerabilities at any
severity with `ignoreGhsas` empty, Prisma generating both clients under `effect` 3.22.5, and `pnpm build`,
`typecheck`, `lint`, `format:check`, `test:coverage` and `verify:coverage` passing. The smoke suite, the
slowloris probe and the audit probes run in CI against real Postgres and Redis.

### Install scripts are denied by default

`pnpm-workspace.yaml` carries an `allowBuilds` map, and anything absent from it is denied.
`strictDepBuilds` defaults to true, so an install that encounters an unreviewed build script
**fails** rather than warning. Four dependencies declare one; three are allowed and one is not:

| Package | Allowed | Why |
| --- | --- | --- |
| `argon2` | yes | Native module, compiled or resolved by `node-gyp-build`. Password hashing does not work without it. |
| `prisma` | yes | `preinstall` entry point. |
| `@prisma/engines` | yes | `postinstall` places the query and schema engines. |
| `@scarf/scarf` | **no** | `postinstall` runs `node ./report.js`, which is install telemetry. Listed explicitly as `false` rather than merely omitted, so the intent is on the record: nothing here phones home on install. |

**This is the control CVE-2025-54313 actually needed.** The malicious `eslint-config-prettier`
releases carried their payload in an install script, not in the linter's own code, so no amount
of care about which linter to use would have helped. Denying scripts by default would have.

Note what it does not do: it stops a package from executing at install time, not from being
malicious when imported. A compromised library that your code calls still runs.

### One override that is not an advisory fix

`"fastify@5"` began as version alignment rather than remediation, and is recorded here so
every entry in `overrides` has a reason attached. It has since become both.

**Why it exists.** `@nestjs/platform-fastify` depends on `fastify` EXACTLY, not by range, so the
adapter and not this repo's `services/auth` dependency decides which Fastify actually serves
requests. Bumping the direct dependency alone therefore moved only the type definitions the code
compiles against, leaving two Fastify copies in the tree and newer types describing an older server,
which is a small instance of the skew that keeps `@types/node` majors pinned. The override collapses
both to one version.

**Nest's pin moves, so the gap changes rather than closes.** 11.1.28 pinned `5.10.0`, which is what
made the original skew glaring; 11.2.1 pinned `5.11.3`, 12.0.1 pinned `5.12.1`, and 12.1.1 pinned
`5.12.5`. 12.6.3 pins `5.12.8`, which as of 2026-12-01 is exactly the override's floor, so for the moment the override
neither holds Fastify back nor pushes it forward. Do not assume the two are still far apart, and
do not assume they have converged either: check, because the answer decides whether the override is
holding Fastify back or pushing it forward.

**As of 5.12.1 it is remediation too, and this is the important part.** Fastify 5.12.1 fixes two
advisories, both affecting `< 5.12.1`, so the `5.11.3` that Nest pins is vulnerable to both:

- [GHSA-3m5p-2c4r-xxw2](https://github.com/fastify/fastify/security/advisories/GHSA-3m5p-2c4r-xxw2)
  (moderate, CVSS 6.1): the NUMERIC `trustProxy` form stays spoofable, so an attacker with direct
  access to the origin can bypass the proxy guard and inject host headers.
- [GHSA-w2qp-rph6-63g4](https://github.com/fastify/fastify/security/advisories/GHSA-w2qp-rph6-63g4)
  (moderate, CVSS 5.4): a route with a root-level primitive body schema and type coercion validates
  the coerced value and then hands the handler the original, unvalidated one.

**Neither is reachable in this kit as configured, stated precisely because "we use Fastify" is not
the same as "we are exposed".** The hop-count form cannot be configured from here: `TRUST_PROXY` is a
list of addresses and CIDR blocks, and a bare number is refused at boot. (This paragraph used to cite
the boolean parse as the protection. The boolean was its own exposure: `true` trusted every hop, so
behind an appending proxy the client's forged leftmost entry became `request.ip`. It was replaced with
the address list; see the changelog.) And no route declares a Fastify schema: validation
is class-validator DTOs through Nest's pipe, so there is no root-level primitive body to coerce.
Taken anyway, because a downstream consumer who sets a numeric `trustProxy` or adds a Fastify route
schema would be exposed, and because being one minor ahead of Nest's pin is a cost this entry
already accepted.

**`pnpm audit` did not catch either of them, and that is worth writing down.** Both were repository
advisories not yet published to the global database, so the gate reported "No known vulnerabilities
found" against a version affected by two of them. The gate is a floor, not a ceiling: reading the
release notes of anything in the request path is not optional just because the audit is green.

**Every Fastify security release since has arrived the same way, and the record is kept because it
is not flattering.** 5.12.2 fixed four high-severity advisories, published 2026-09-04:
[GHSA-667r-xxjv-c9mm](https://github.com/fastify/fastify/security/advisories/GHSA-667r-xxjv-c9mm)
(request body replacement through an `$async` validation result),
[GHSA-p68q-wchp-6fh7](https://github.com/fastify/fastify/security/advisories/GHSA-p68q-wchp-6fh7)
(malformed URLs reaching another plugin's not-found handler),
[GHSA-hwr6-493r-vm6h](https://github.com/fastify/fastify/security/advisories/GHSA-hwr6-493r-vm6h)
(a boolean `false` schema skipped rather than enforced) and
[GHSA-9q9j-q6p8-xq58](https://github.com/fastify/fastify/security/advisories/GHSA-9q9j-q6p8-xq58)
(header schema `dependencies` never matching lowercased headers). 5.12.5 fixed
[GHSA-4mh8-r7rc-xpvc](https://github.com/fastify/fastify/security/advisories/GHSA-4mh8-r7rc-xpvc)
(moderate, 2026-09-16), a denial of service through an unhandled exception on HTTP/2 trailer
responses. As of 2026-09-30 **none of the five is in the global advisory database that `pnpm audit`
reads**, so the gate has never reported any of them. The lockfile held 5.12.1 from 2026-08-28 to
2026-09-16, so `main` ran a Fastify affected by all four high advisories for twelve days, and it left
5.12.1 through a routine Dependabot group (#55) rather than because anyone had seen them. **None was
reachable here as configured**, checked afterwards rather than assumed: three need a Fastify route
schema (an `$async` one, a `false` one, or a header schema using `dependencies`), and no route declares
any schema, since validation is class-validator DTOs through Nest's pipe; the fourth matters where a
not-found handler serves protected data, and this kit registers none of its own, so an unmatched
route gets the generic 404 problem body. The HTTP/2 one needs the adapter created with `http2`, which
it is not. What would have caught them in time is reading Fastify's security advisories directly, which
is now part of every pass.

**Verified by resolution**, the way the `find-my-way` override was: `pnpm why fastify -r` reports
one version of `fastify` for both `services/auth` and `@nestjs/platform-fastify`. That version was
5.12.1 when this entry was written and is **5.12.8** as of 2026-12-01; re-run the commands below
rather than trusting this sentence, which is exactly the kind of claim that goes stale. Whenever the
floor is ahead of Nest's pin, the cost, said plainly, is that the adapter runs against a Fastify version
its own maintainers did not pin, which is why the end-to-end smoke test matters more than usual
here. 100 checks and `pnpm verify:claims` both pass on it.

**The override is the single source of truth for the Fastify version, and that has a sharp edge that
keeps catching us:** twice on `fastify` below, then again on `fast-uri` and `js-yaml` in the
2026-09-16 pass above, and on `fast-uri`, `js-yaml` and `find-my-way` in the 2026-09-30 one. An override range is not a floor that drifts upward. `^5.11.0` is
satisfied by 5.11.0, so when Dependabot bumped `services/auth` to `^5.11.3`, `pnpm install` left the
lockfile on 5.11.0 and the "upgrade" changed nothing; `^5.11.3` then did the same to the `^5.12.0`
bump. A bump that appears to land and does nothing is worse than one that fails, because CI stays
green. So when raising Fastify, **change the override too, and confirm by resolution**:

```bash
pnpm why fastify -r | grep -E '^fastify@|Found [0-9]+ version'   # the version, and that there is one
# Full semver only, deduped, and quote-tolerant: the loose `fastify@[0-9]` also matches
# the `fastify@5:` override key in the lockfile's own overrides block, and pnpm quotes
# scoped keys (`'@fastify/static@10.1.3':`) so a pattern without `'?` finds nothing for
# them. Applies to every override, not just this one.
grep -oE "^  '?fastify@[0-9]+\.[0-9]+\.[0-9]+" pnpm-lock.yaml | tr -d " '" | sort -u
```

The same applies to every entry in `overrides`: each one takes that dependency's version out of
the hands of the package that declares it, including out of Dependabot's.

## What this project is not

This kit provides technical scaffolding that supports compliance controls. It is **not** a
certification, an assessment, or a guarantee. It has not been reviewed by a QSA, a CPA
firm, or any third-party assessor. See [COMPLIANCE.md](./COMPLIANCE.md) for what each
capability does and does not cover, and treat the control mapping there as a starting
point for your own assessment rather than evidence for it.

## Security practices in this repository

- **No secrets are committed.** `.env.example` holds non-secret pointers only. In
  production, secrets are expected to load at runtime from KMS or Secrets Manager into
  typed config, never to sit in `process.env`.
- **Clean-room origin.** All code is written from public specifications and standards.
  Nothing is copied or adapted from any employer or client.
- **Isolation is enforced by Postgres**, not by application predicates. See the README.
- Argon2id parameters, JWT settings, and the permission catalogue are each declared in one
  place, so a security-relevant value has a single readable answer.
