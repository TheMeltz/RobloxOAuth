import {
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify,
  type JsonWebKey,
} from "node:crypto";

export interface AuthParams {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  state: string;
  nonce: string;
}

export interface RobloxJwk extends JsonWebKey {
  kid: string;
  kty: string;
  crv?: string;
  alg?: string;
  use?: string;
}

export interface IdTokenClaims {
  sub: string;
  iss: string;
  aud: string | string[];
  azp?: string;
  exp: number;
  iat?: number;
  nbf?: number;
  nonce: string;
  [key: string]: unknown;
}

export interface JwksProvider {
  getKey(kid: string): Promise<RobloxJwk | null>;
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

export function deriveCodeChallenge(verifier: string): string {
  return createHash("sha256").update(verifier, "ascii").digest("base64url");
}

export function createAuthParams(): AuthParams {
  const codeVerifier = randomToken(32);
  return {
    codeVerifier,
    codeChallenge: deriveCodeChallenge(codeVerifier),
    codeChallengeMethod: "S256",
    state: randomToken(32),
    nonce: randomToken(32),
  };
}

export function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function createJwksProvider(jwksUrl: string, cacheTtlSeconds = 3600): JwksProvider {
  let cache = new Map<string, RobloxJwk>();
  let lastFetchMs = 0;

  async function refresh(): Promise<void> {
    const res = await fetch(jwksUrl, { headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error(`JWKS HTTP ${res.status}`);
    const doc = (await res.json()) as { keys?: RobloxJwk[] };
    const next = new Map<string, RobloxJwk>();
    for (const key of doc.keys || []) {
      if (
        key.kid &&
        key.kty === "EC" &&
        key.crv === "P-256" &&
        (!key.alg || key.alg === "ES256") &&
        (!key.use || key.use === "sig")
      ) {
        next.set(key.kid, key);
      }
    }
    if (next.size === 0) throw new Error("Nenhuma chave ES256 válida no JWKS.");
    cache = next;
    lastFetchMs = Date.now();
  }

  return {
    async getKey(kid: string): Promise<RobloxJwk | null> {
      const expired = Date.now() - lastFetchMs >= cacheTtlSeconds * 1000;
      if (lastFetchMs === 0 || expired) {
        await refresh();
      }
      let key = cache.get(kid) || null;
      // Recarrega se o Roblox rotacionou a chave (protegido por intervalo mínimo de 15s)
      if (!key && Date.now() - lastFetchMs >= 15_000) {
        await refresh();
        key = cache.get(kid) || null;
      }
      return key;
    },
  };
}

export function createStaticJwksProvider(keys: RobloxJwk[]): JwksProvider {
  const map = new Map(keys.map((k) => [k.kid, k]));
  return {
    async getKey(kid: string) {
      return map.get(kid) || null;
    },
  };
}

export interface ValidateIdTokenOptions {
  expectedIssuer: string;
  expectedAudience: string;
  expectedNonce: string;
  jwks: JwksProvider;
  clockSkewSeconds?: number;
  nowUnix?: number;
}

export async function validateIdToken(
  idToken: string,
  opts: ValidateIdTokenOptions,
): Promise<IdTokenClaims> {
  const parts = idToken.split(".");
  if (parts.length !== 3 || parts.some((p) => !p)) {
    throw new Error("invalid_id_token:malformed_jwt");
  }

  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8"));
  const claims = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as IdTokenClaims;

  // Aceita exclusivamente ES256 (rejeita "none", HS256, RS256, etc.)
  if (header?.alg !== "ES256" || typeof header?.kid !== "string" || !header.kid) {
    throw new Error("invalid_id_token:unsupported_alg_or_kid");
  }

  const jwk = await opts.jwks.getKey(header.kid);
  if (!jwk) {
    throw new Error("invalid_id_token:unknown_kid");
  }

  // Verificação criptográfica nativa do Node.js (ECDSA P-256 + SHA-256, formato IEEE P1363)
  const publicKey = createPublicKey({ key: jwk, format: "jwk" });
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const signature = Buffer.from(sigB64, "base64url");
  const validSig = verify("sha256", signingInput, { key: publicKey, dsaEncoding: "ieee-p1363" }, signature);
  if (!validSig) {
    throw new Error("invalid_id_token:invalid_signature");
  }

  if (claims.iss !== opts.expectedIssuer) {
    throw new Error("invalid_id_token:invalid_issuer");
  }

  const audMatch = Array.isArray(claims.aud)
    ? claims.aud.includes(opts.expectedAudience)
    : claims.aud === opts.expectedAudience;
  if (!audMatch) {
    throw new Error("invalid_id_token:invalid_audience");
  }
  if (Array.isArray(claims.aud) && claims.aud.length > 1 && claims.azp !== opts.expectedAudience) {
    throw new Error("invalid_id_token:invalid_azp");
  }
  if (typeof claims.sub !== "string" || !claims.sub) {
    throw new Error("invalid_id_token:missing_sub");
  }

  const now = opts.nowUnix ?? Math.floor(Date.now() / 1000);
  const skew = opts.clockSkewSeconds ?? 60;

  if (typeof claims.exp !== "number" || now >= claims.exp + skew) {
    throw new Error("invalid_id_token:token_expired");
  }
  if (claims.nbf !== undefined && (typeof claims.nbf !== "number" || now < claims.nbf - skew)) {
    throw new Error("invalid_id_token:token_not_yet_valid");
  }
  if (claims.iat !== undefined && (typeof claims.iat !== "number" || claims.iat > now + skew)) {
    throw new Error("invalid_id_token:invalid_iat");
  }
  if (typeof claims.nonce !== "string" || !safeEqual(claims.nonce, opts.expectedNonce)) {
    throw new Error("invalid_nonce:nonce_mismatch");
  }

  return claims;
}
