import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import NextAuth from "next-auth";
import { NextRequest } from "next/server";
import { SignJWT } from "jose";
import { createAuthConfig } from "./config";
import { withForwardedOrigin } from "./forwarded-origin";

// Runs the real Auth.js sign-in + callback; only the network (Entra) is faked.
const TID = "11111111-1111-1111-1111-111111111111";
const OTHER = "22222222-2222-2222-2222-222222222222";
const LOGIN = "https://login.microsoftonline.com";
const issuer = (tid: string) => `${LOGIN}/${tid}/v2.0`;

let idTokenIss = issuer(TID);
const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
  const url = new URL(input instanceof Request ? input.url : String(input));
  const authority = url.pathname.split("/")[1];
  if (url.pathname.endsWith("openid-configuration")) {
    return Response.json({
      issuer: authority === "organizations" ? `${LOGIN}/{tenantid}/v2.0` : issuer(authority),
      authorization_endpoint: `${LOGIN}/${authority}/oauth2/v2.0/authorize`,
      token_endpoint: `${LOGIN}/${authority}/oauth2/v2.0/token`,
      userinfo_endpoint: "https://graph.microsoft.com/oidc/userinfo",
      jwks_uri: `${LOGIN}/${authority}/discovery/v2.0/keys`,
    });
  }
  if (url.pathname.endsWith("/token")) {
    return Response.json({
      access_token: "at", token_type: "Bearer", expires_in: 3600, refresh_token: "rt",
      id_token: await idToken(TID, idTokenIss),
    });
  }
  return new Response(null, { status: 404 }); // Graph profile photo
});

const { privateKey } = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true, ["sign", "verify"],
) as CryptoKeyPair;
const idToken = (tid: string, iss: string) =>
  new SignJWT({ tid, oid: "o", email: "a@b.c", name: "A" })
    .setProtectedHeader({ alg: "RS256" }).setIssuer(iss).setAudience("client").setSubject("s")
    .setIssuedAt().setExpirationTime("1h").sign(privateKey);

const makeConfig = (tenantId = "organizations", extra = {}) =>
  createAuthConfig({
    azure: { tenantId, clientId: "client", clientSecret: "secret" },
    authSecret: "test-secret-not-a-placeholder-value-123456",
    cookieName: "app.session",
    ...extra,
  });

beforeEach(() => {
  vi.stubGlobal("fetch", fetchMock);
  fetchMock.mockClear();
  idTokenIss = issuer(TID);
  vi.stubEnv("AUTH_URL", "");
  vi.stubEnv("NEXTAUTH_URL", "");
  vi.stubEnv("NODE_ENV", "production");
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

async function signInOn(host: string) {
  const handlers = withForwardedOrigin(NextAuth(makeConfig()).handlers);
  const jar = new Map<string, string>();
  const call = async (path: string, form?: Record<string, string>) => {
    // req.url is the bind address, as Next's standalone server reports it.
    const res = await handlers[form ? "POST" : "GET"](
      new NextRequest(`https://0.0.0.0:3000/api/auth${path}`, {
        method: form ? "POST" : "GET",
        headers: {
          "x-forwarded-host": host,
          "x-forwarded-proto": "https",
          cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; "),
          ...(form ? { "content-type": "application/x-www-form-urlencoded" } : {}),
        },
        body: form && new URLSearchParams(form).toString(),
      }),
    );
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(";");
      jar.set(pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1));
    }
    return res;
  };
  const { csrfToken } = await (await call("/csrf")).json();
  const authorize = new URL(
    (await call("/signin/microsoft-entra-id", { csrfToken, callbackUrl: "/workspace" })).headers.get("location")!,
  );
  const back = new URL(authorize.searchParams.get("redirect_uri")!);
  const done = await call(
    `/callback/microsoft-entra-id?${new URLSearchParams({ code: "c", state: authorize.searchParams.get("state") ?? "" })}`,
  );
  return { authorize, back, done };
}

describe("multi-tenant sign-in without AUTH_URL", () => {
  it.each(["app.one.example", "app.two.example"])("returns to %s with a secure session cookie", async (host) => {
    const { authorize, back, done } = await signInOn(host);
    expect(authorize.pathname).toBe("/organizations/oauth2/v2.0/authorize");
    expect(back.href).toBe(`https://${host}/api/auth/callback/microsoft-entra-id`);
    expect(done.headers.get("location")).toBe(`https://${host}/workspace`);
    const session = done.headers.getSetCookie().find((c) => c.includes("app.session"))!;
    expect(session).toMatch(/^__Secure-app\.session=/);
    expect(session).toMatch(/; Secure/);
  });

  it("rejects an id_token whose iss is not the issuer of its tid", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    idTokenIss = issuer(OTHER);
    const { done } = await signInOn("app.one.example");
    expect(done.headers.get("location")).toContain("error=");
    expect(done.headers.getSetCookie().some((c) => c.includes("app.session="))).toBe(false);
  });

  it("keeps the configured AUTH_URL when one is set", async () => {
    vi.stubEnv("AUTH_URL", "https://fixed.example");
    expect((await signInOn("app.one.example")).back.host).toBe("fixed.example");
  });
});

describe("silent refresh", () => {
  const refresh = async (tenantId: string) => {
    const jwt = makeConfig(tenantId).callbacks!.jwt as unknown as (a: object) => Promise<{ error?: string }>;
    const now = Math.floor(Date.now() / 1000);
    const out = await jwt({ token: { idToken: await idToken(TID, issuer(TID)), refreshToken: "rt", loginAt: now, expiresAt: now } });
    expect(out.error).toBeUndefined();
    return String(fetchMock.mock.calls[0][0]);
  };
  it("goes to the token's own tenant for organizations", async () => {
    expect(await refresh("organizations")).toBe(`${LOGIN}/${TID}/oauth2/v2.0/token`);
  });
  it("stays on the configured tenant for a single-tenant app", async () => {
    expect(await refresh(OTHER)).toBe(`${LOGIN}/${OTHER}/oauth2/v2.0/token`);
  });
});

describe("session cookie security", () => {
  const cookie = (extra = {}) => makeConfig("organizations", extra).cookies!.sessionToken!;
  it("is secure in production without AUTH_URL, plain in development", () => {
    expect(cookie()).toMatchObject({ name: "__Secure-app.session", options: { secure: true } });
    vi.stubEnv("NODE_ENV", "development");
    expect(cookie()).toMatchObject({ name: "app.session", options: { secure: false } });
  });
  it("follows the AUTH_URL scheme, and an explicit option wins", () => {
    vi.stubEnv("AUTH_URL", "http://localhost:3000");
    expect(cookie().options!.secure).toBe(false);
    expect(cookie({ secureCookies: true }).options!.secure).toBe(true);
  });
});
