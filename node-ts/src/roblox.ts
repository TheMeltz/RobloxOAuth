import type { AppConfig } from "./config.ts";
import type { AuthParams } from "./security.ts";

export interface TokenPayload {
  access_token: string;
  refresh_token?: string;
  id_token?: string;
  token_type?: string;
  scope?: string;
  expires_in?: number;
}

export interface TokenSet {
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  scope: string;
  expiresAt: number;
  refreshCount: number;
}

export interface UserProfile {
  sub: string;
  username: string | null;
  display_name: string | null;
  picture: string | null;
}

export function buildAuthorizeUrl(cfg: AppConfig, params: AuthParams): string {
  const query = new URLSearchParams({
    client_id: cfg.clientId,
    redirect_uri: cfg.redirectUri,
    scope: cfg.scopes,
    response_type: "code",
    state: params.state,
    nonce: params.nonce,
    code_challenge: params.codeChallenge,
    code_challenge_method: params.codeChallengeMethod,
  });
  return `${cfg.authorizeUrl}?${query.toString()}`;
}

export function toTokenSet(payload: TokenPayload, fallbackScope: string, nowUnix?: number): TokenSet {
  const now = nowUnix ?? Math.floor(Date.now() / 1000);
  const expiresIn = typeof payload.expires_in === "number" && payload.expires_in > 0 ? payload.expires_in : 900;
  return {
    accessToken: payload.access_token,
    refreshToken: payload.refresh_token,
    idToken: payload.id_token,
    scope: payload.scope || fallbackScope,
    expiresAt: now + Math.floor(expiresIn),
    refreshCount: 0,
  };
}

export function applyRefresh(current: TokenSet, payload: TokenPayload, nowUnix?: number): { tokenSet: TokenSet; rotated: boolean } {
  const now = nowUnix ?? Math.floor(Date.now() / 1000);
  const expiresIn = typeof payload.expires_in === "number" && payload.expires_in > 0 ? payload.expires_in : 900;
  const hasNewRefresh = typeof payload.refresh_token === "string" && payload.refresh_token.length > 0;
  const rotated = hasNewRefresh && payload.refresh_token !== current.refreshToken;
  return {
    rotated,
    tokenSet: {
      accessToken: payload.access_token,
      refreshToken: hasNewRefresh ? payload.refresh_token : current.refreshToken,
      idToken: payload.id_token || current.idToken,
      scope: payload.scope || current.scope,
      expiresAt: now + Math.floor(expiresIn),
      refreshCount: current.refreshCount + 1,
    },
  };
}

async function postForm(url: string, body: Record<string, string>): Promise<Response> {
  return fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Accept: "application/json",
    },
    body: new URLSearchParams(body).toString(),
  });
}

export async function exchangeCode(
  cfg: AppConfig,
  code: string,
  codeVerifier: string,
): Promise<TokenPayload> {
  const res = await postForm(cfg.tokenUrl, {
    grant_type: "authorization_code",
    code,
    redirect_uri: cfg.redirectUri,
    code_verifier: codeVerifier,
    client_id: cfg.clientId,
    client_secret: cfg.clientSecret,
  });
  const data = (await res.json().catch(() => ({}))) as TokenPayload & { error?: string; error_description?: string };
  if (!res.ok || !data.access_token) {
    throw new Error(data.error || `token_exchange_failed:${res.status}`);
  }
  return data;
}

export async function refreshAccessToken(
  cfg: AppConfig,
  refreshToken: string,
): Promise<TokenPayload> {
  const res = await postForm(cfg.tokenUrl, {
    grant_type: "refresh_token",
    refresh_token: refreshToken,
    client_id: cfg.clientId,
    client_secret: cfg.clientSecret,
  });
  const data = (await res.json().catch(() => ({}))) as TokenPayload & { error?: string };
  if (!res.ok || !data.access_token) {
    throw new Error(data.error || `refresh_failed:${res.status}`);
  }
  return data;
}

export async function revokeToken(cfg: AppConfig, token: string): Promise<boolean> {
  const res = await postForm(cfg.revokeUrl, {
    token,
    client_id: cfg.clientId,
    client_secret: cfg.clientSecret,
  });
  return res.ok;
}

export async function fetchUserProfile(cfg: AppConfig, accessToken: string): Promise<UserProfile> {
  const res = await fetch(cfg.userinfoUrl, {
    headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" },
  });
  if (res.status === 401) throw new Error("token_expired");
  if (res.status === 403) throw new Error("insufficient_scope");
  if (!res.ok) throw new Error(`userinfo_failed:${res.status}`);

  const raw = (await res.json()) as Record<string, unknown>;
  if (typeof raw.sub !== "string" || !raw.sub) {
    throw new Error("userinfo_failed:missing_sub");
  }
  return {
    sub: raw.sub,
    username: typeof raw.preferred_username === "string" ? raw.preferred_username : null,
    display_name:
      typeof raw.nickname === "string"
        ? raw.nickname
        : typeof raw.name === "string"
          ? raw.name
          : null,
    picture: typeof raw.picture === "string" ? raw.picture : null,
  };
}

export interface SocialEntry {
  network: string;
  handle: string;
}

export interface SocialResult {
  has_scope: boolean;
  visibility: string | null;
  profiles: SocialEntry[];
  message?: string;
}

const SOCIAL_LABELS: Array<[string, string]> = [
  ["twitter", "Twitter / X"],
  ["youtube", "YouTube"],
  ["twitch", "Twitch"],
  ["facebook", "Facebook"],
  ["guilded", "Guilded"],
];

export async function fetchSocialProfiles(
  userId: string,
  accessToken: string,
  grantedScope: string,
): Promise<SocialResult> {
  if (!grantedScope.split(/\s+/).includes("user.social:read")) {
    return {
      has_scope: false,
      visibility: null,
      profiles: [],
      message: "O escopo user.social:read não foi concedido nesta sessão.",
    };
  }

  const res = await fetch(
    `https://apis.roblox.com/cloud/v2/users/${encodeURIComponent(userId)}`,
    { headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" } },
  );
  if (res.status === 401) throw new Error("token_expired");
  if (res.status === 403) throw new Error("insufficient_scope");
  if (!res.ok) throw new Error(`social_failed:${res.status}`);

  const raw = (await res.json()) as {
    socialNetworkProfiles?: Record<string, unknown>;
  };
  const snp = raw.socialNetworkProfiles || {};
  const visibility = typeof snp.visibility === "string" ? snp.visibility : null;

  const profiles: SocialEntry[] = [];
  for (const [key, label] of SOCIAL_LABELS) {
    const val = snp[key];
    if (typeof val === "string" && val.trim().length > 0) {
      profiles.push({ network: label, handle: val.trim() });
    }
  }

  return {
    has_scope: true,
    visibility,
    profiles,
    message:
      profiles.length === 0
        ? "Escopo ativo! Nenhuma rede social vinculada a esta conta."
        : undefined,
  };
}
