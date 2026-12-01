import { loadConfig } from "@compliance-kit/config";
import Fastify from "fastify";
import { describe, expect, it } from "vitest";
import { fastifyTrustProxy } from "./trust-proxy";

/**
 * What `request.ip` resolves to, through real Fastify, for each way TRUST_PROXY can be set.
 *
 * The scenario is the production shape: a load balancer at 10.0.0.5 that APPENDS to X-Forwarded-For
 * (AWS ALB's default), and a client at 198.51.100.7 that sent its own header claiming to be 1.2.3.4.
 * By the time the request arrives, the header reads "1.2.3.4, 198.51.100.7". The rate limiter keys on
 * whatever comes out of this, so getting it wrong means every caller chooses its own bucket.
 */
const BALANCER = "10.0.0.5";
const CLIENT = "198.51.100.7";
const FORGED = "1.2.3.4";

async function ipSeenBy(
  trustProxy: boolean | string[],
  remoteAddress = BALANCER,
  forwardedFor = `${FORGED}, ${CLIENT}`,
): Promise<string> {
  const app = Fastify({ trustProxy });
  app.get("/", (request, reply) => {
    void reply.send({ ip: request.ip });
  });
  try {
    const res = await app.inject({
      method: "GET",
      url: "/",
      remoteAddress,
      headers: { "x-forwarded-for": forwardedFor },
    });
    return res.json<{ ip: string }>().ip;
  } finally {
    await app.close();
  }
}

function configured(value: string | undefined): string[] | false {
  return fastifyTrustProxy(
    loadConfig({
      MASTER_DATABASE_URL: "postgres://postgres:postgres@localhost:55432/master",
      TENANT_CLUSTER_URL: "postgres://postgres:postgres@localhost:55432",
      JWT_ISSUER: "test-issuer",
      JWT_AUDIENCE: "test-audience",
      KEY_ENCRYPTION_KEY: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      CONTROL_PLANE_API_KEY: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
      REDIS_URL: "redis://localhost:56379",
      TRUST_PROXY: value,
    }).trustProxy,
  );
}

describe("TRUST_PROXY, resolved through Fastify", () => {
  /**
   * Non-vacuity first. The old boolean `true` returns the forged address, which proves this setup
   * can observe a spoof at all. Without it, the passing cases below would not show the fix did
   * anything, because a harness that never sees the forged value would pass them too.
   */
  it("shows what the old boolean did: trusting everything returns the client's forged entry", async () => {
    expect(await ipSeenBy(true)).toBe(FORGED);
  });

  it("returns the real client when the balancer's range is trusted", async () => {
    expect(await ipSeenBy(configured("10.0.0.0/8"))).toBe(CLIENT);
  });

  it("accepts a named range for the balancer", async () => {
    expect(await ipSeenBy(configured("uniquelocal"))).toBe(CLIENT);
  });

  it("does not let a client that connects directly speak for itself", async () => {
    // Bypassing the balancer: the socket peer is the client, which is not in the trusted range, so
    // its header is not consulted at all.
    expect(await ipSeenBy(configured("10.0.0.0/8"), "203.0.113.9", FORGED)).toBe("203.0.113.9");
  });

  it.each([undefined, "", "false", "0"])(
    "trusts nothing when TRUST_PROXY is %j, so the socket address is the client",
    async (value) => {
      expect(configured(value)).toBe(false);
      expect(await ipSeenBy(configured(value))).toBe(BALANCER);
    },
  );
});
