--!strict
-- Suite de testes automatizados para os modulos de seguranca, OAuth 2.0, OIDC e sessoes.
-- Execucao: zune test tests/run_tests.luau

local testing = require("@zune/testing")
local describe = testing.describe
local test = testing.test
local expect = testing.expect

local config = require("../src/config")
local crypto_util = require("../src/crypto_util")
local encoding = require("../src/encoding")
local http_util = require("../src/http_util")
local logger = require("../src/logger")
local oauth = require("../src/oauth")
local oidc = require("../src/oidc")
local pkce = require("../src/pkce")
local router = require("../src/router")
local sessions = require("../src/sessions")
local tokens = require("../src/tokens")
local userinfo = require("../src/userinfo")

-- Vetores publicos gerados pelo OpenSSL 3.5 (nenhuma chave privada armazenada)
local TEST_JWK: oidc.Jwk = {
    kid = "test-kid-1",
    kty = "EC",
    crv = "P-256",
    alg = "ES256",
    use = "sig",
    x = "w88lyw_789A9EcwFy_DGnR2Rd80HvLkQKwsRHKxmpxw",
    y = "mHkOHMRP7UAP-jryQ5pPYCImcfdoZOSEKSZBiMOp22g",
}
local TEST_NOW = 1766700000
local VALID_JWT =
    "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2lkLTEifQ.eyJpc3MiOiJodHRwczovL2FwaXMucm9ibG94LmNvbS9vYXV0aC8iLCJhdWQiOiJjbGllbnQtMTIzIiwic3ViIjoiMTIzNDU2Nzg5Iiwibm9uY2UiOiJub25jZS1hYmMtMTIzIiwiaWF0IjoxNzY2Njk5OTkwLCJleHAiOjE3NjY3MDAzMDAsInByZWZlcnJlZF91c2VybmFtZSI6ImRldl9sdWF1Iiwibmlja25hbWUiOiJEZXYgTHVhdSJ9.ZeEc1lqj31M5S7P2VW6194G7CTRSVQZPLl6_CxHd8dqe1PqjTLCroKk19bq9rDX0gwdHL6jirjIXPHC5GS82AQ"
local EXPIRED_JWT =
    "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2lkLTEifQ.eyJpc3MiOiJodHRwczovL2FwaXMucm9ibG94LmNvbS9vYXV0aC8iLCJhdWQiOiJjbGllbnQtMTIzIiwic3ViIjoiMTIzNDU2Nzg5Iiwibm9uY2UiOiJub25jZS1hYmMtMTIzIiwiaWF0IjoxNzY2Njk5NDAwLCJleHAiOjE3NjY2OTk4ODB9.AjMno9K2ObiejTOkgEyUcb7leBw4qxj7DmoTlYWVtPZ8liOExV_nE08NRIaqfiORxHWxQr0u20bicd_u6zMa2A"
local WRONG_ISS_JWT =
    "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2lkLTEifQ.eyJpc3MiOiJodHRwczovL2V2aWwuZXhhbXBsZS5jb20vIiwiYXVkIjoiY2xpZW50LTEyMyIsInN1YiI6IjEyMzQ1Njc4OSIsIm5vbmNlIjoibm9uY2UtYWJjLTEyMyIsImlhdCI6MTc2NjY5OTk5MCwiZXhwIjoxNzY2NzAwMzAwfQ.BBMNAD6u2tHvCinBtP-9ZVaZ84e8Q61gxYKKm36nkCsZVOu9AsT3oxZL3R2P-nS6eHLyGJHGm6JNQSF1uH91xw"
local WRONG_AUD_JWT =
    "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2lkLTEifQ.eyJpc3MiOiJodHRwczovL2FwaXMucm9ibG94LmNvbS9vYXV0aC8iLCJhdWQiOiJvdGhlci1jbGllbnQiLCJzdWIiOiIxMjM0NTY3ODkiLCJub25jZSI6Im5vbmNlLWFiYy0xMjMiLCJpYXQiOjE3NjY2OTk5OTAsImV4cCI6MTc2NjcwMDMwMH0.otsRrhZTiAwaknvzTv4L6gq98u9HozBAjeF-La63U5AZvbk_qw0sLRF5-yoyvuqt_0RrAvMO9GyCqCH_xHkPeg"
local WRONG_NONCE_JWT =
    "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InRlc3Qta2lkLTEifQ.eyJpc3MiOiJodHRwczovL2FwaXMucm9ibG94LmNvbS9vYXV0aC8iLCJhdWQiOiJjbGllbnQtMTIzIiwic3ViIjoiMTIzNDU2Nzg5Iiwibm9uY2UiOiJvdGhlci1ub25jZSIsImlhdCI6MTc2NjY5OTk5MCwiZXhwIjoxNzY2NzAwMzAwfQ.N5QL_qyDPrgTB19EEN-3C2BluXcFKhue7HnNNvJb5eLx4kGxpUY3eJL46Q8WAm2pDY7qE1ecVRLZ9Nf1oA_iBw"

local function makeTestConfig(): config.Config
    return {
        client_id = "client-123",
        client_secret = "secret-xyz",
        redirect_uri = "http://localhost:3000/callback",
        host = "127.0.0.1",
        port = 3000,
        scopes = { "openid", "profile" },
        scope_string = "openid profile",
        cookie_secure = false,
        session_ttl_seconds = 3600,
        oauth_attempt_ttl_seconds = 300,
        jwks_cache_ttl_seconds = 3600,
        jwt_clock_skew_seconds = 60,
        issuer = "https://apis.roblox.com/oauth/",
        authorization_endpoint = "https://apis.roblox.com/oauth/v1/authorize",
        token_endpoint = "https://apis.roblox.com/oauth/v1/token",
        revocation_endpoint = "https://apis.roblox.com/oauth/v1/token/revoke",
        userinfo_endpoint = "https://apis.roblox.com/oauth/v1/userinfo",
        jwks_uri = "https://apis.roblox.com/oauth/v1/certs",
        app_origin = "http://localhost:3000",
    }
end

describe("encoding", function()
    test("Base64 URL-safe round-trip sem padding", function()
        local original = "Roblox+OAuth/2.0?teste=1&ok=sim"
        local encoded = encoding.base64UrlEncode(original)
        expect(string.find(encoded, "=", 1, true)).toBeNil()
        expect(string.find(encoded, "+", 1, true)).toBeNil()
        expect(string.find(encoded, "/", 1, true)).toBeNil()
        expect(encoding.base64UrlDecodeString(encoded)).toBe(original)
    end)

    test("Base64 URL-safe rejeita caracteres invalidos", function()
        expect(encoding.base64UrlDecode("abc+def/")).toBeNil()
        expect(encoding.base64UrlDecode("a")).toBeNil()
    end)

    test("parseQuery decodifica parametros corretamente", function()
        local parsed = encoding.parseQuery("?code=abc%2B123&state=xyz_9&empty=")
        expect(parsed.code).toBe("abc+123")
        expect(parsed.state).toBe("xyz_9")
        expect(parsed.empty).toBe("")
    end)
end)

describe("pkce e aleatoriedade", function()
    test("calcula code_challenge S256 identico ao vetor oficial da RFC 7636 Anexo B", function()
        local verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        local expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        expect(pkce.deriveCodeChallenge(verifier)).toBe(expected)
    end)

    test("gera valores unicos para code_verifier, state e nonce", function()
        local a = pkce.createAuthorizationParams()
        local b = pkce.createAuthorizationParams()
        expect(a.code_challenge_method).toBe("S256")
        expect(#a.code_verifier >= 43).toBe(true)
        expect(a.code_verifier).never.toBe(b.code_verifier)
        expect(a.state).never.toBe(b.state)
        expect(a.nonce).never.toBe(b.nonce)
        expect(a.code_challenge).toBe(pkce.deriveCodeChallenge(a.code_verifier))
    end)

    test("timingSafeEqual compara corretamente", function()
        expect(crypto_util.timingSafeEqual("abc", "abc")).toBe(true)
        expect(crypto_util.timingSafeEqual("abc", "abd")).toBe(false)
        expect(crypto_util.timingSafeEqual("abc", "abcd")).toBe(false)
    end)
end)

describe("config e logger", function()
    test("parseEnvContent ignora comentarios e remove aspas", function()
        local env = config.parseEnvContent([[
# comentario
ROBLOX_CLIENT_ID="12345"
export PORT=4000
ROBLOX_SCOPES='openid profile'
]])
        expect(env.ROBLOX_CLIENT_ID).toBe("12345")
        expect(env.PORT).toBe("4000")
        expect(env.ROBLOX_SCOPES).toBe("openid profile")
    end)

    test("logger redige campos sensiveis", function()
        local redacted = logger.redactTable({
            client_secret = "super-secret",
            access_token = "tok-1",
            refresh_token = "ref-1",
            id_token = "jwt-1",
            code = "code-1",
            code_verifier = "ver-1",
            authorization = "Bearer abc",
            sub = "999",
        })
        expect(redacted.client_secret).toBe("[REDACTED]")
        expect(redacted.access_token).toBe("[REDACTED]")
        expect(redacted.refresh_token).toBe("[REDACTED]")
        expect(redacted.id_token).toBe("[REDACTED]")
        expect(redacted.code).toBe("[REDACTED]")
        expect(redacted.code_verifier).toBe("[REDACTED]")
        expect(redacted.authorization).toBe("[REDACTED]")
        expect(redacted.sub).toBe("999")
    end)
end)

describe("oidc (ES256 real via OpenSSL)", function()
    local jwks = oidc.createStaticJwksProvider({ TEST_JWK })

    test("valida ID token ES256 legitimo e retorna claims", function()
        local claims, err = oidc.validateIdToken(VALID_JWT, {
            expected_issuer = "https://apis.roblox.com/oauth/",
            expected_audience = "client-123",
            expected_nonce = "nonce-abc-123",
            now_unix = TEST_NOW,
            clock_skew_seconds = 60,
            jwks_provider = jwks,
        })
        expect(err).toBeNil()
        expect(claims).never.toBeNil()
        if claims then
            expect(claims.sub).toBe("123456789")
            expect(claims.iss).toBe("https://apis.roblox.com/oauth/")
        end
    end)

    test("rejeita ID token com payload adulterado", function()
        local dot1 = string.find(VALID_JWT, ".", 1, true) :: number
        local dot2 = string.find(VALID_JWT, ".", dot1 + 1, true) :: number
        local header = string.sub(VALID_JWT, 1, dot1 - 1)
        local sig = string.sub(VALID_JWT, dot2 + 1)
        local fakePayload = encoding.base64UrlEncode(
            '{"iss":"https://apis.roblox.com/oauth/","aud":"client-123","sub":"999999","nonce":"nonce-abc-123","iat":1766699990,"exp":1766700300}'
        )
        local tampered = `{header}.{fakePayload}.{sig}`
        local claims, err = oidc.validateIdToken(tampered, {
            expected_issuer = "https://apis.roblox.com/oauth/",
            expected_audience = "client-123",
            expected_nonce = "nonce-abc-123",
            now_unix = TEST_NOW,
            jwks_provider = jwks,
        })
        expect(claims).toBeNil()
        expect(err).never.toBeNil()
        if err then
            expect(err.code).toBe("invalid_id_token")
            expect(err.details).toBe("invalid_signature")
        end
    end)

    test("rejeita ID token expirado", function()
        local claims, err = oidc.validateIdToken(EXPIRED_JWT, {
            expected_issuer = "https://apis.roblox.com/oauth/",
            expected_audience = "client-123",
            expected_nonce = "nonce-abc-123",
            now_unix = TEST_NOW,
            clock_skew_seconds = 60,
            jwks_provider = jwks,
        })
        expect(claims).toBeNil()
        expect(err).never.toBeNil()
        if err then
            expect(err.details).toBe("token_expired")
        end
    end)

    test("rejeita emissor (iss) invalido", function()
        local claims, err = oidc.validateIdToken(WRONG_ISS_JWT, {
            expected_issuer = "https://apis.roblox.com/oauth/",
            expected_audience = "client-123",
            expected_nonce = "nonce-abc-123",
            now_unix = TEST_NOW,
            jwks_provider = jwks,
        })
        expect(claims).toBeNil()
        expect(err).never.toBeNil()
        if err then
            expect(err.details).toBe("invalid_issuer")
        end
    end)

    test("rejeita audiencia (aud) invalida", function()
        local claims, err = oidc.validateIdToken(WRONG_AUD_JWT, {
            expected_issuer = "https://apis.roblox.com/oauth/",
            expected_audience = "client-123",
            expected_nonce = "nonce-abc-123",
            now_unix = TEST_NOW,
            jwks_provider = jwks,
        })
        expect(claims).toBeNil()
        expect(err).never.toBeNil()
        if err then
            expect(err.details).toBe("invalid_audience")
        end
    end)

    test("rejeita nonce divergente", function()
        local claims, err = oidc.validateIdToken(WRONG_NONCE_JWT, {
            expected_issuer = "https://apis.roblox.com/oauth/",
            expected_audience = "client-123",
            expected_nonce = "nonce-abc-123",
            now_unix = TEST_NOW,
            jwks_provider = jwks,
        })
        expect(claims).toBeNil()
        expect(err).never.toBeNil()
        if err then
            expect(err.code).toBe("invalid_nonce")
        end
    end)

    test("rejeita algoritmo none", function()
        local header = encoding.base64UrlEncode('{"alg":"none","typ":"JWT","kid":"test-kid-1"}')
        local payload = encoding.base64UrlEncode(
            '{"iss":"https://apis.roblox.com/oauth/","aud":"client-123","sub":"1","nonce":"n","exp":9999999999}'
        )
        local claims, err = oidc.validateIdToken(`{header}.{payload}.sig`, {
            expected_issuer = "https://apis.roblox.com/oauth/",
            expected_audience = "client-123",
            expected_nonce = "n",
            now_unix = TEST_NOW,
            jwks_provider = jwks,
        })
        expect(claims).toBeNil()
        expect(err).never.toBeNil()
        if err then
            expect(err.details).toBe("unsupported_alg")
        end
    end)
end)

describe("sessions e tentativas OAuth", function()
    test("valida state e garante uso unico da tentativa", function()
        local store = sessions.createStore(3600, 300)
        local params = pkce.createAuthorizationParams()
        local attempt = store:createAttempt(params, 1000)

        local got, err = store:consumeAttempt(attempt.attempt_id, params.state, 1050)
        expect(err).toBeNil()
        expect(got).never.toBeNil()

        -- Segunda tentativa com mesmo cookie/state deve falhar (uso unico)
        local reused, reuseErr = store:consumeAttempt(attempt.attempt_id, params.state, 1051)
        expect(reused).toBeNil()
        expect(reuseErr).never.toBeNil()
    end)

    test("rejeita state invalido e descarta tentativa", function()
        local store = sessions.createStore(3600, 300)
        local params = pkce.createAuthorizationParams()
        local attempt = store:createAttempt(params, 1000)

        local got, err = store:consumeAttempt(attempt.attempt_id, "state-falso", 1050)
        expect(got).toBeNil()
        expect(err).never.toBeNil()
        if err then
            expect(err.code).toBe("invalid_state")
        end

        local again = store:consumeAttempt(attempt.attempt_id, params.state, 1051)
        expect(again).toBeNil()
    end)

    test("isola sessoes entre usuarios e expira corretamente", function()
        local store = sessions.createStore(60, 300)
        local t1 = tokens.fromResponse({ access_token = "tok-a", expires_in = 60 }, "openid profile", 1000)
        local t2 = tokens.fromResponse({ access_token = "tok-b", expires_in = 60 }, "openid profile", 1000)

        local s1 = store:createSession({ sub = "111", username = "alice" }, t1, 1000)
        local s2 = store:createSession({ sub = "222", username = "bob" }, t2, 1000)

        expect(s1.session_id).never.toBe(s2.session_id)
        local loaded1 = store:getSession(s1.session_id, 1010)
        local loaded2 = store:getSession(s2.session_id, 1010)
        expect(loaded1 and loaded1.sub).toBe("111")
        expect(loaded2 and loaded2.sub).toBe("222")

        -- Apos TTL, sessao expira
        expect(store:getSession(s1.session_id, 1061)).toBeNil()
        local _, removedSessions = store:cleanupExpired(1061)
        expect(removedSessions).toBe(1)
    end)
end)

describe("ciclo de vida de tokens e rotacao", function()
    test("rotaciona refresh token e incrementa contador", function()
        local current = tokens.fromResponse({
            access_token = "access-1",
            refresh_token = "refresh-1",
            expires_in = 900,
        }, "openid profile", 1000)

        expect(tokens.isAccessTokenExpired(current, 1000)).toBe(false)
        expect(tokens.isAccessTokenExpired(current, 1890)).toBe(true)

        local updated, rotated = tokens.applyRefresh(current, {
            access_token = "access-2",
            refresh_token = "refresh-2",
            expires_in = 900,
        }, 1890)

        expect(rotated).toBe(true)
        expect(updated.access_token).toBe("access-2")
        expect(updated.refresh_token).toBe("refresh-2")
        expect(updated.refresh_count).toBe(1)
    end)

    test("oauth.exchangeCode trata erro invalid_grant e redirect_uri_mismatch", function()
        local cfg = makeTestConfig()
        local payload, err = oauth.exchangeCode(cfg, "expired-code", "verifier-123", function()
            return true, {
                ok = false,
                code = 400,
                body = '{"error":"invalid_grant","error_description":"Authorization code expired"}',
            }
        end)
        expect(payload).toBeNil()
        expect(err and err.code).toBe("invalid_grant")

        local p2, err2 = oauth.exchangeCode(cfg, "code", "verifier-123", function()
            return true, {
                ok = false,
                code = 400,
                body = '{"error":"invalid_request","error_description":"Invalid redirect_uri"}',
            }
        end)
        expect(p2).toBeNil()
        expect(err2 and err2.code).toBe("redirect_uri_mismatch")
    end)

    test("oauth.exchangeCode trata falha de rede", function()
        local cfg = makeTestConfig()
        local payload, err = oauth.exchangeCode(cfg, "code", "verifier", function()
            return false, { ok = false, code = 0, body = "" }
        end)
        expect(payload).toBeNil()
        expect(err and err.code).toBe("network_error")
    end)
end)

describe("userinfo", function()
    test("normaliza perfil completo e lida com campos opcionais ausentes", function()
        local full, err = userinfo.normalizeProfile({
            sub = "42",
            preferred_username = "jogador_br",
            nickname = "Jogador BR",
            picture = "https://tr.rbxcdn.com/avatar.png",
        })
        expect(err).toBeNil()
        expect(full and full.sub).toBe("42")
        expect(full and full.username).toBe("jogador_br")
        expect(full and full.display_name).toBe("Jogador BR")
        expect(full and full.picture).toBe("https://tr.rbxcdn.com/avatar.png")

        local minimal, minErr = userinfo.normalizeProfile({ sub = "99" })
        expect(minErr).toBeNil()
        expect(minimal and minimal.sub).toBe("99")
        expect(minimal and minimal.username).toBeNil()
        expect(minimal and minimal.picture).toBeNil()
    end)

    test("fetchProfile mapeia 401 e 403 corretamente", function()
        local cfg = makeTestConfig()
        local _, err401 = userinfo.fetchProfile(cfg, "bad-token", function()
            return true, { ok = false, code = 401, body = "" }
        end)
        expect(err401 and err401.code).toBe("token_expired")

        local _, err403 = userinfo.fetchProfile(cfg, "limited-token", function()
            return true, { ok = false, code = 403, body = "" }
        end)
        expect(err403 and err403.code).toBe("insufficient_scope")
    end)
end)

describe("router HTTP", function()
    local cfg = makeTestConfig()

    test("GET /auth/login redireciona para Roblox com PKCE S256 e cookie HttpOnly", function()
        local store = sessions.createStore(3600, 300)
        local handler = router.createHandler({
            config = cfg,
            store = store,
            jwks_provider = oidc.createStaticJwksProvider({ TEST_JWK }),
        })
        local res = handler({
            method = "GET",
            target = "/auth/login",
            path = "/auth/login",
            query = nil,
            headers = {},
            body = "",
        })
        expect(res.status).toBe(302)
        local loc = res.headers.Location or ""
        expect(string.find(loc, "https://apis.roblox.com/oauth/v1/authorize?", 1, true)).toBe(1)
        expect(string.find(loc, "code_challenge_method=S256", 1, true)).never.toBeNil()
        expect(string.find(loc, "nonce=", 1, true)).never.toBeNil()
        expect(res.set_cookies and #res.set_cookies).toBe(1)
        local cookieLine = (res.set_cookies :: { string })[1]
        expect(string.find(cookieLine, "HttpOnly", 1, true)).never.toBeNil()
        expect(string.find(cookieLine, "SameSite=Lax", 1, true)).never.toBeNil()
    end)

    test("GET /callback trata access_denied e state invalido", function()
        local store = sessions.createStore(3600, 300)
        local handler = router.createHandler({
            config = cfg,
            store = store,
            jwks_provider = oidc.createStaticJwksProvider({ TEST_JWK }),
        })

        local denied = handler({
            method = "GET",
            target = "/callback?error=access_denied",
            path = "/callback",
            query = "error=access_denied",
            headers = {},
            body = "",
        })
        expect(denied.status).toBe(302)
        expect(string.find(denied.headers.Location or "", "error=access_denied", 1, true)).never.toBeNil()

        local badState = handler({
            method = "GET",
            target = "/callback?code=abc&state=errado",
            path = "/callback",
            query = "code=abc&state=errado",
            headers = {},
            body = "",
        })
        expect(badState.status).toBe(302)
        expect(string.find(badState.headers.Location or "", "error=missing_attempt", 1, true)).never.toBeNil()
    end)

    test("GET /api/session nao autenticado e POST /api/token/refresh exige login", function()
        local store = sessions.createStore(3600, 300)
        local handler = router.createHandler({
            config = cfg,
            store = store,
            jwks_provider = oidc.createStaticJwksProvider({ TEST_JWK }),
        })

        local sessRes = handler({
            method = "GET",
            target = "/api/session",
            path = "/api/session",
            query = nil,
            headers = {},
            body = "",
        })
        expect(sessRes.status).toBe(200)
        expect(sessRes.body).toBe('{"authenticated":false}')

        local refRes = handler({
            method = "POST",
            target = "/api/token/refresh",
            path = "/api/token/refresh",
            query = nil,
            headers = {},
            body = "",
        })
        expect(refRes.status).toBe(401)
    end)

    test("POST /auth/logout encerra sessao e limpa cookies", function()
        local store = sessions.createStore(3600, 300)
        local tok = tokens.fromResponse({ access_token = "secret-access", expires_in = 900 }, "openid profile", 1000)
        local sess = store:createSession({ sub = "123", username = "dev" }, tok, 1000)

        local handler = router.createHandler({
            config = cfg,
            store = store,
            jwks_provider = oidc.createStaticJwksProvider({ TEST_JWK }),
        })

        local res = handler({
            method = "POST",
            target = "/auth/logout?revoke=false",
            path = "/auth/logout",
            query = "revoke=false",
            headers = { Cookie = `roblox_demo_session={sess.session_id}` },
            body = "",
        })
        expect(res.status).toBe(200)
        expect(store:getSession(sess.session_id, 1001)).toBeNil()
        expect(http_util.getHeader(res.headers, "Cache-Control")).toBe("no-store")
    end)
end)
