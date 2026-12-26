--!strict
-- Implementacao de PKCE (RFC 7636, metodo S256), state e nonce.

local crypto_util = require("./crypto_util")
local encoding = require("./encoding")

export type AuthorizationParams = {
    code_verifier: string,
    code_challenge: string,
    code_challenge_method: "S256",
    state: string,
    nonce: string,
}

local pkce = {}

-- Gera um code_verifier com 32 bytes aleatorios (43 chars em Base64url,
-- atendendo ao minimo de 43 e maximo de 128 caracteres da RFC 7636).
function pkce.generateCodeVerifier(): string
    return crypto_util.randomToken(32)
end

-- Calcula code_challenge = BASE64URL(SHA256(ASCII(code_verifier))).
function pkce.deriveCodeChallenge(verifier: string): string
    assert(#verifier >= 43 and #verifier <= 128, "code_verifier deve ter entre 43 e 128 caracteres")
    local digest = crypto_util.sha256(verifier)
    return encoding.base64UrlEncode(digest)
end

-- Gera um state opaco (CSRF token) com 256 bits de entropia.
function pkce.generateState(): string
    return crypto_util.randomToken(32)
end

-- Gera um nonce opaco (vinculo do id_token a tentativa atual) com 256 bits de entropia.
function pkce.generateNonce(): string
    return crypto_util.randomToken(32)
end

-- Gera todos os parametros criptograficos necessarios para uma tentativa de login.
function pkce.createAuthorizationParams(): AuthorizationParams
    local verifier = pkce.generateCodeVerifier()
    return {
        code_verifier = verifier,
        code_challenge = pkce.deriveCodeChallenge(verifier),
        code_challenge_method = "S256",
        state = pkce.generateState(),
        nonce = pkce.generateNonce(),
    }
end

return pkce
