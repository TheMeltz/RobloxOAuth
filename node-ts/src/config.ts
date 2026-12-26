import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

export interface AppConfig {
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  host: string;
  port: number;
  scopes: string;
  cookieSecure: boolean;
  sessionTtlSeconds: number;
  attemptTtlSeconds: number;
  jwksCacheTtlSeconds: number;
  jwtClockSkewSeconds: number;
  issuer: string;
  authorizeUrl: string;
  tokenUrl: string;
  revokeUrl: string;
  userinfoUrl: string;
  jwksUrl: string;
  appOrigin: string;
}

function parseEnv(content: string): Record<string, string> {
  const vars: Record<string, string> = {};
  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (line.startsWith("export ")) line = line.slice(7).trim();
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (key) vars[key] = value;
  }
  return vars;
}

function readLocalEnv(): Record<string, string> {
  // Aceita .env na pasta node-ts/ ou na raiz do repositório.
  const candidates = [resolve(".env"), resolve("..", ".env")];
  for (const file of candidates) {
    if (existsSync(file)) {
      return parseEnv(readFileSync(file, "utf8"));
    }
  }
  return {};
}

function toPositiveInt(raw: string | undefined, fallback: number): number {
  const num = Number(raw);
  return Number.isInteger(num) && num > 0 ? num : fallback;
}

function normalizeScopes(raw: string | undefined): string {
  const list = Array.from(new Set((raw?.trim() || "openid profile").split(/\s+/)));
  if (!list.includes("openid")) list.unshift("openid");
  return list.join(" ");
}

function deriveOrigin(redirectUri: string, host: string, port: number): string {
  try {
    return new URL(redirectUri).origin;
  } catch {
    return `http://${host}:${port}`;
  }
}

export function loadConfig(): AppConfig {
  const fileEnv = readLocalEnv();
  const get = (key: string): string | undefined => {
    const fromProc = process.env[key]?.trim();
    return fromProc || fileEnv[key]?.trim() || undefined;
  };

  const clientId = get("ROBLOX_CLIENT_ID");
  const clientSecret = get("ROBLOX_CLIENT_SECRET");
  const host = get("HOST") || "127.0.0.1";
  const port = toPositiveInt(get("PORT"), 3000);
  const redirectUri = get("ROBLOX_REDIRECT_URI") || `http://localhost:${port}/callback`;

  if (!clientId || clientId === "seu_client_id_aqui") {
    throw new Error("ROBLOX_CLIENT_ID não configurado. Copie .env.example para .env.");
  }
  if (!clientSecret || clientSecret === "seu_client_secret_aqui") {
    throw new Error("ROBLOX_CLIENT_SECRET não configurado. Copie .env.example para .env.");
  }
  if (!/^https?:\/\//.test(redirectUri)) {
    throw new Error("ROBLOX_REDIRECT_URI deve começar com http:// ou https://.");
  }

  return {
    clientId,
    clientSecret,
    redirectUri,
    host,
    port,
    scopes: normalizeScopes(get("ROBLOX_SCOPES")),
    cookieSecure: (get("COOKIE_SECURE") || "false").toLowerCase() === "true",
    sessionTtlSeconds: toPositiveInt(get("SESSION_TTL_SECONDS"), 3600),
    attemptTtlSeconds: toPositiveInt(get("OAUTH_ATTEMPT_TTL_SECONDS"), 300),
    jwksCacheTtlSeconds: toPositiveInt(get("JWKS_CACHE_TTL_SECONDS"), 3600),
    jwtClockSkewSeconds: toPositiveInt(get("JWT_CLOCK_SKEW_SECONDS"), 60),
    issuer: "https://apis.roblox.com/oauth/",
    authorizeUrl: "https://apis.roblox.com/oauth/v1/authorize",
    tokenUrl: "https://apis.roblox.com/oauth/v1/token",
    revokeUrl: "https://apis.roblox.com/oauth/v1/token/revoke",
    userinfoUrl: "https://apis.roblox.com/oauth/v1/userinfo",
    jwksUrl: "https://apis.roblox.com/oauth/v1/certs",
    appOrigin: deriveOrigin(redirectUri, host, port),
  };
}
