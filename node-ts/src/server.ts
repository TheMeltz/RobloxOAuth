import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { resolve } from "node:path";

import { loadConfig } from "./config.ts";
import {
  applyRefresh,
  buildAuthorizeUrl,
  exchangeCode,
  fetchSocialProfiles,
  fetchUserProfile,
  refreshAccessToken,
  revokeToken,
  toTokenSet,
  type TokenSet,
  type UserProfile,
} from "./roblox.ts";
import {
  createAuthParams,
  createJwksProvider,
  randomToken,
  safeEqual,
  validateIdToken,
} from "./security.ts";

interface OAuthAttempt {
  state: string;
  nonce: string;
  codeVerifier: string;
  expiresAt: number;
}

interface LocalSession {
  id: string;
  sub: string;
  profile: UserProfile;
  tokens: TokenSet;
  expiresAt: number;
}

const SESSION_COOKIE = "roblox_demo_session";
const ATTEMPT_COOKIE = "roblox_oauth_attempt";
const PUBLIC_DIR = resolve("..", "public");

const cfg = loadConfig();
const jwks = createJwksProvider(cfg.jwksUrl, cfg.jwksCacheTtlSeconds);
const attempts = new Map<string, OAuthAttempt>();
const sessions = new Map<string, LocalSession>();

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Content-Security-Policy":
    "default-src 'self'; img-src 'self' https://*.rbxcdn.com https://*.roblox.com data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://apis.roblox.com",
};

function nowUnix(): number {
  return Math.floor(Date.now() / 1000);
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function setCookie(name: string, value: string, maxAge: number): string {
  const parts = [`${name}=${value}`, "Path=/", `Max-Age=${maxAge}`, "SameSite=Lax", "HttpOnly"];
  if (cfg.cookieSecure) parts.push("Secure");
  return parts.join("; ");
}

function sendJson(res: ServerResponse, status: number, body: unknown, cookies?: string[]): void {
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...(cookies ? { "Set-Cookie": cookies } : {}),
  });
  res.end(JSON.stringify(body));
}

function redirect(res: ServerResponse, location: string, cookies?: string[]): void {
  res.writeHead(302, {
    ...SECURITY_HEADERS,
    Location: location,
    "Cache-Control": "no-store",
    ...(cookies ? { "Set-Cookie": cookies } : {}),
  });
  res.end();
}

function redirectError(res: ServerResponse, code: string, message: string, cookies?: string[]): void {
  const q = new URLSearchParams({ error: code, message });
  redirect(res, `/?${q.toString()}`, cookies);
}

function getSession(req: IncomingMessage): LocalSession | null {
  const id = parseCookies(req.headers.cookie)[SESSION_COOKIE];
  if (!id) return null;
  const session = sessions.get(id);
  if (!session) return null;
  if (nowUnix() >= session.expiresAt) {
    sessions.delete(id);
    return null;
  }
  return session;
}

function isAllowedOrigin(req: IncomingMessage): boolean {
  const origin = req.headers.origin;
  if (!origin) return true;
  if (origin === cfg.appOrigin) return true;
  const host = req.headers.host;
  return Boolean(host && (origin === `http://${host}` || origin === `https://${host}`));
}

const STATIC_FILES: Record<string, { file: string; type: string }> = {
  "/": { file: "index.html", type: "text/html; charset=utf-8" },
  "/index.html": { file: "index.html", type: "text/html; charset=utf-8" },
  "/styles.css": { file: "styles.css", type: "text/css; charset=utf-8" },
  "/app.js": { file: "app.js", type: "application/javascript; charset=utf-8" },
};

const server = createServer(async (req, res) => {
  try {
    const method = req.method || "GET";
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const path = url.pathname;

    // Arquivos estáticos (reutilizando ../public)
    const staticEntry = method === "GET" ? STATIC_FILES[path] : undefined;
    if (staticEntry) {
      const content = readFileSync(resolve(PUBLIC_DIR, staticEntry.file));
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        "Content-Type": staticEntry.type,
        "Cache-Control": "no-store",
      });
      res.end(content);
      return;
    }

    // 1. Início da autorização OAuth 2.0 + PKCE (S256)
    if (method === "GET" && path === "/auth/login") {
      const authParams = createAuthParams();
      const attemptId = randomToken(32);
      attempts.set(attemptId, {
        state: authParams.state,
        nonce: authParams.nonce,
        codeVerifier: authParams.codeVerifier,
        expiresAt: nowUnix() + cfg.attemptTtlSeconds,
      });
      redirect(res, buildAuthorizeUrl(cfg, authParams), [
        setCookie(ATTEMPT_COOKIE, attemptId, cfg.attemptTtlSeconds),
      ]);
      return;
    }

    // 2. Callback: valida state, troca code, valida ID token (ES256) e cria sessão local
    if (method === "GET" && path === "/callback") {
      const cookies = parseCookies(req.headers.cookie);
      const attemptId = cookies[ATTEMPT_COOKIE];
      const clearAttempt = setCookie(ATTEMPT_COOKIE, "", 0);

      // Consome a tentativa imediatamente (uso único)
      const attempt = attemptId ? attempts.get(attemptId) : undefined;
      if (attemptId) attempts.delete(attemptId);

      const oauthError = url.searchParams.get("error");
      if (oauthError) {
        redirectError(
          res,
          oauthError === "access_denied" ? "access_denied" : "token_exchange_failed",
          oauthError === "access_denied"
            ? "Autorização negada no Roblox. Nenhum dado foi acessado."
            : "O Roblox retornou um erro durante a autorização.",
          [clearAttempt],
        );
        return;
      }

      const returnedState = url.searchParams.get("state") || "";
      if (!attempt) {
        redirectError(res, "missing_attempt", "Tentativa de login não encontrada ou expirada.", [clearAttempt]);
        return;
      }
      if (nowUnix() >= attempt.expiresAt || !returnedState || !safeEqual(attempt.state, returnedState)) {
        redirectError(res, "invalid_state", "Falha na validação de state. Tente novamente.", [clearAttempt]);
        return;
      }

      const code = url.searchParams.get("code");
      if (!code) {
        redirectError(res, "missing_code", "Código de autorização ausente no callback.", [clearAttempt]);
        return;
      }

      const tokenPayload = await exchangeCode(cfg, code, attempt.codeVerifier);
      if (!tokenPayload.id_token) {
        redirectError(res, "invalid_id_token", "ID token ausente na resposta do Roblox.", [clearAttempt]);
        return;
      }

      const claims = await validateIdToken(tokenPayload.id_token, {
        expectedIssuer: cfg.issuer,
        expectedAudience: cfg.clientId,
        expectedNonce: attempt.nonce,
        jwks,
        clockSkewSeconds: cfg.jwtClockSkewSeconds,
      });

      const profile = await fetchUserProfile(cfg, tokenPayload.access_token);
      if (profile.sub !== claims.sub) {
        redirectError(res, "invalid_id_token", "Divergência de identidade entre ID token e userinfo.", [clearAttempt]);
        return;
      }

      const sessionId = randomToken(32);
      sessions.set(sessionId, {
        id: sessionId,
        sub: profile.sub,
        profile,
        tokens: toTokenSet(tokenPayload, cfg.scopes),
        expiresAt: nowUnix() + cfg.sessionTtlSeconds,
      });

      redirect(res, "/", [clearAttempt, setCookie(SESSION_COOKIE, sessionId, cfg.sessionTtlSeconds)]);
      return;
    }

    // 3. Estado da sessão local (nunca envia tokens ao navegador)
    if (method === "GET" && path === "/api/session") {
      const session = getSession(req);
      if (!session) {
        sendJson(res, 200, { authenticated: false });
        return;
      }
      const now = nowUnix();
      sendJson(res, 200, {
        authenticated: true,
        identity_validated: true,
        sub: session.sub,
        profile: session.profile,
        scope: session.tokens.scope,
        session_expires_in: Math.max(0, session.expiresAt - now),
        access_token_expires_in: Math.max(0, session.tokens.expiresAt - now),
        has_refresh_token: Boolean(session.tokens.refreshToken),
        refresh_count: session.tokens.refreshCount,
      });
      return;
    }

    // 4. Atualiza perfil consultando /oauth/v1/userinfo no backend
    if (method === "GET" && path === "/api/userinfo") {
      const session = getSession(req);
      if (!session) {
        sendJson(res, 401, { error: "not_authenticated", message: "Faça login primeiro." });
        return;
      }
      const profile = await fetchUserProfile(cfg, session.tokens.accessToken);
      if (profile.sub !== session.sub) {
        sendJson(res, 401, { error: "invalid_id_token", message: "Divergência de sub." });
        return;
      }
      session.profile = profile;
      sendJson(res, 200, { sub: profile.sub, profile });
      return;
    }

    // 4b. Demonstração do escopo user.social:read via Open Cloud v2 Users API
    if (method === "GET" && path === "/api/social") {
      const session = getSession(req);
      if (!session) {
        sendJson(res, 401, { error: "not_authenticated", message: "Faça login primeiro." });
        return;
      }
      const result = await fetchSocialProfiles(session.sub, session.tokens.accessToken, session.tokens.scope);
      sendJson(res, 200, result);
      return;
    }

    // 5. Renova access token (com rotação do refresh token)
    if (method === "POST" && path === "/api/token/refresh") {
      if (!isAllowedOrigin(req)) {
        sendJson(res, 403, { error: "invalid_origin", message: "Origem inválida." });
        return;
      }
      const session = getSession(req);
      if (!session) {
        sendJson(res, 401, { error: "not_authenticated", message: "Faça login primeiro." });
        return;
      }
      if (!session.tokens.refreshToken) {
        sendJson(res, 401, { error: "refresh_failed", message: "Refresh token indisponível." });
        return;
      }
      const payload = await refreshAccessToken(cfg, session.tokens.refreshToken);
      const { tokenSet, rotated } = applyRefresh(session.tokens, payload);
      session.tokens = tokenSet;
      sendJson(res, 200, {
        refreshed: true,
        rotated_refresh_token: rotated,
        access_token_expires_in: Math.max(0, tokenSet.expiresAt - nowUnix()),
        refresh_count: tokenSet.refreshCount,
      });
      return;
    }

    // 6. Logout local (e revogação opcional no Roblox)
    if (method === "POST" && path === "/auth/logout") {
      if (!isAllowedOrigin(req)) {
        sendJson(res, 403, { error: "invalid_origin", message: "Origem inválida." });
        return;
      }
      const id = parseCookies(req.headers.cookie)[SESSION_COOKIE];
      const existing = id ? sessions.get(id) : undefined;
      if (id) sessions.delete(id);

      const shouldRevoke = url.searchParams.get("revoke") === "true";
      let revoked = false;
      let warning: string | undefined;
      if (shouldRevoke && existing) {
        const token = existing.tokens.refreshToken || existing.tokens.accessToken;
        revoked = await revokeToken(cfg, token).catch(() => false);
        if (!revoked) warning = "Sessão local encerrada, mas falhou a revogação no Roblox.";
      }

      sendJson(
        res,
        200,
        { logged_out: true, revoked, warning },
        [setCookie(SESSION_COOKIE, "", 0), setCookie(ATTEMPT_COOKIE, "", 0)],
      );
      return;
    }

    sendJson(res, 404, { error: "not_found", message: "Rota não encontrada." });
  } catch (err) {
    const code = err instanceof Error ? err.message : "internal_error";
    console.error("[ERROR]", code);
    if (!res.headersSent) {
      if (req.url?.startsWith("/callback")) {
        redirectError(res, "internal_error", "Não foi possível concluir a autenticação com o Roblox.", [
          setCookie(ATTEMPT_COOKIE, "", 0),
        ]);
      } else {
        sendJson(res, 500, { error: "internal_error", message: "Ocorreu um erro interno inesperado." });
      }
    }
  }
});

// Limpeza periódica de tentativas e sessões expiradas
setInterval(() => {
  const now = nowUnix();
  for (const [id, a] of attempts) if (now >= a.expiresAt) attempts.delete(id);
  for (const [id, s] of sessions) if (now >= s.expiresAt) sessions.delete(id);
}, 60_000).unref();

server.listen(cfg.port, cfg.host, () => {
  console.log(`[INFO] Servidor Node.js/TypeScript rodando em ${cfg.appOrigin} (${cfg.host}:${cfg.port})`);
});
