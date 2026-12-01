/**
 * The value handed to Fastify's `trustProxy`, from the validated list in config.
 *
 * Never `true`. True trusts every address in X-Forwarded-For, so Fastify walks the header from the
 * right all the way to the leftmost entry, which is the one the client wrote. Behind a proxy that
 * appends to the header, as AWS ALB does by default, that made `request.ip`, and with it every
 * per-address rate limit and the login throttle's address counter, the caller's choice.
 *
 * An empty list becomes `false`, so `request.ip` is the socket address. Fastify would treat an empty
 * array the same way, but `false` says so without anyone having to know that.
 */
export function fastifyTrustProxy(trustedProxies: readonly string[]): string[] | false {
  return trustedProxies.length > 0 ? [...trustedProxies] : false;
}
