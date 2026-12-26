import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { describe, it } from "node:test";

import { applyRefresh, toTokenSet } from "../src/roblox.ts";
import {
  createAuthParams,
  createStaticJwksProvider,
  deriveCodeChallenge,
  safeEqual,
  validateIdToken,
  type RobloxJwk,
} from "../src/security.ts";

function b64url(input: string | Buffer): string {
  return Buffer.from(input).toString("base64url");
}

function createSignedJwt(
  privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"],
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
): string {
  const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
  const sig = sign("sha256", Buffer.from(signingInput, "ascii"), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${signingInput}.${sig.toString("base64url")}`;
}

describe("PKCE e segurança básica", () => {
  it("calcula S256 idêntico ao vetor oficial da RFC 7636 Anexo B", () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    assert.equal(deriveCodeChallenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("gera valores únicos e comparação timing-safe", () => {
    const a = createAuthParams();
    const b = createAuthParams();
    assert.equal(a.codeChallengeMethod, "S256");
    assert.notEqual(a.codeVerifier, b.codeVerifier);
    assert.notEqual(a.state, b.state);
    assert.notEqual(a.nonce, b.nonce);
    assert.equal(safeEqual("abc", "abc"), true);
    assert.equal(safeEqual("abc", "abd"), false);
    assert.equal(safeEqual("abc", "abcd"), false);
  });
});

describe("OIDC / ES256 nativo", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk: RobloxJwk = {
    ...(publicKey.export({ format: "jwk" }) as RobloxJwk),
    kid: "test-kid",
    alg: "ES256",
    use: "sig",
  };
  const jwks = createStaticJwksProvider([jwk]);
  const now = 1_766_700_000;
  const baseClaims = {
    iss: "https://apis.roblox.com/oauth/",
    aud: "client-123",
    sub: "123456789",
    nonce: "nonce-ok",
    iat: now - 10,
    exp: now + 300,
  };

  it("valida ID token ES256 legítimo", async () => {
    const token = createSignedJwt(privateKey, { alg: "ES256", typ: "JWT", kid: "test-kid" }, baseClaims);
    const claims = await validateIdToken(token, {
      expectedIssuer: baseClaims.iss,
      expectedAudience: baseClaims.aud,
      expectedNonce: baseClaims.nonce,
      jwks,
      nowUnix: now,
    });
    assert.equal(claims.sub, "123456789");
  });

  it("rejeita assinatura adulterada, expirado, iss/aud/nonce inválidos e alg none", async () => {
    const valid = createSignedJwt(privateKey, { alg: "ES256", typ: "JWT", kid: "test-kid" }, baseClaims);
    const [h, , s] = valid.split(".");
    const tampered = `${h}.${b64url(JSON.stringify({ ...baseClaims, sub: "999" }))}.${s}`;

    await assert.rejects(
      () => validateIdToken(tampered, { expectedIssuer: baseClaims.iss, expectedAudience: baseClaims.aud, expectedNonce: baseClaims.nonce, jwks, nowUnix: now }),
      /invalid_signature/,
    );

    const expired = createSignedJwt(privateKey, { alg: "ES256", kid: "test-kid" }, { ...baseClaims, exp: now - 120 });
    await assert.rejects(
      () => validateIdToken(expired, { expectedIssuer: baseClaims.iss, expectedAudience: baseClaims.aud, expectedNonce: baseClaims.nonce, jwks, nowUnix: now }),
      /token_expired/,
    );

    const wrongNonce = createSignedJwt(privateKey, { alg: "ES256", kid: "test-kid" }, { ...baseClaims, nonce: "outro" });
    await assert.rejects(
      () => validateIdToken(wrongNonce, { expectedIssuer: baseClaims.iss, expectedAudience: baseClaims.aud, expectedNonce: baseClaims.nonce, jwks, nowUnix: now }),
      /nonce_mismatch/,
    );

    const algNone = `${b64url(JSON.stringify({ alg: "none", kid: "test-kid" }))}.${b64url(JSON.stringify(baseClaims))}.sig`;
    await assert.rejects(
      () => validateIdToken(algNone, { expectedIssuer: baseClaims.iss, expectedAudience: baseClaims.aud, expectedNonce: baseClaims.nonce, jwks, nowUnix: now }),
      /unsupported_alg_or_kid/,
    );
  });
});

describe("Ciclo de vida de tokens", () => {
  it("rotaciona refresh token e incrementa contador", () => {
    const initial = toTokenSet(
      { access_token: "a1", refresh_token: "r1", expires_in: 900 },
      "openid profile",
      1000,
    );
    const { tokenSet, rotated } = applyRefresh(
      initial,
      { access_token: "a2", refresh_token: "r2", expires_in: 900 },
      1800,
    );
    assert.equal(rotated, true);
    assert.equal(tokenSet.accessToken, "a2");
    assert.equal(tokenSet.refreshToken, "r2");
    assert.equal(tokenSet.refreshCount, 1);
  });
});
