import { NextRequest } from "next/server";

type RouteHandler = (req: NextRequest) => Promise<Response>;

/**
 * Serve sign-in on every host the app is reached under. Without `AUTH_URL`,
 * Auth.js builds `redirect_uri` from `req.url`, and Next's standalone server
 * fills that with its bind address (`https://0.0.0.0:3000`), so `trustHost` alone
 * is not enough. This rebuilds the origin from the reverse proxy's
 * `X-Forwarded-Host` / `X-Forwarded-Proto`. A set `AUTH_URL` keeps winning.
 *
 * The identity provider's redirect-URI list is what rejects a forged host.
 */
export function withForwardedOrigin<H extends { GET: RouteHandler; POST: RouteHandler }>(
  handlers: H,
): { GET: RouteHandler; POST: RouteHandler } {
  const wrap =
    (handler: RouteHandler): RouteHandler =>
    (req) => {
      if (process.env.AUTH_URL || process.env.NEXTAUTH_URL) return handler(req);
      const first = (name: string) => req.headers.get(name)?.split(",")[0].trim();
      const host = first("x-forwarded-host") || first("host");
      if (!host) return handler(req);
      const url = new URL(req.url);
      const proto = first("x-forwarded-proto") || url.protocol.replace(":", "");
      return handler(new NextRequest(`${proto}://${host}${url.pathname}${url.search}`, req));
    };
  return { GET: wrap(handlers.GET), POST: wrap(handlers.POST) };
}
