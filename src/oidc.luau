--!strict
-- Validacao OpenID Connect do ID Token (JWT assinado com ES256) e cache de JWKS.

local httpClient = require("@zune/net/http/client")
local json = zune.serde.json
local time = zune.time

local crypto_util = require("./crypto_util")
local encoding = require("./encoding")
local errors = require("./errors")
local es256 = require("./es256")
local logger = require("./logger")

export type Jwk = {
    kid: string,
    kty: string,
    crv: string,
    alg: string?,
    use: string?,
    x: string,
    y: string,
}

export type JwksDocument = {
    keys: { Jwk },
}

export type JwksProvider = {
    getKey: (kid: string, forceRefresh: boolean?) -> (Jwk?, errors.AppError?),
}

export type ValidateOptions = {
    expected_issuer: string,
    expected_audience: string,
    expected_nonce: string,
    clock_skew_seconds: number?,
    now_unix: number?,
    jwks_provider: JwksProvider,
}

export type IdTokenClaims = {
    sub: string,
    iss: string,
    aud: string | { string },
    exp: number,
    iat: number?,
    nbf: number?,
    nonce: string,
    [string]: any,
}

local oidc = {}

local function bufferOrArrayToString(body: (buffer | BufferArray)?): string
    if not body then
        return ""
    end
    if type(body) == "buffer" then
        return buffer.tostring(body)
    end
    local total = body.len
    if total == 0 then
        return ""
    end
    local out = buffer.create(total)
    body:readPositional(0, out, 0, total)
    return buffer.tostring(out)
end

-- Cria um provedor JWKS com cache em memoria e reload automatico em rotacao de `kid`.
function oidc.createJwksProvider(jwksUri: string, cacheTtlSeconds: number): JwksProvider
    local cachedKeys: { [string]: Jwk } = {}
    local lastFetch = 0
    local minRefetchInterval = 15 -- evita rajadas caso um atacante envie kids aleatorios

    local function indexKeys(doc: any): { [string]: Jwk }?
        if type(doc) ~= "table" or type(doc.keys) ~= "table" then
            return nil
        end
        local indexed: { [string]: Jwk } = {}
        for _, key in doc.keys do
            if
                type(key) == "table"
                and type(key.kid) == "string"
                and key.kty == "EC"
                and key.crv == "P-256"
                and type(key.x) == "string"
                and type(key.y) == "string"
                and (key.use == nil or key.use == "sig")
                and (key.alg == nil or key.alg == "ES256")
            then
                indexed[key.kid] = key :: Jwk
            end
        end
        return indexed
    end

    local function fetchJwks(): errors.AppError?
        local ok, res = pcall(httpClient.request, jwksUri, {
            method = "GET",
            headers = { ["Accept"] = "application/json" },
            timeout = 10,
        })
        if not ok then
            logger.warn("Falha de rede ao buscar JWKS", { uri = jwksUri })
            return errors.new("jwks_fetch_failed", "network_error")
        end
        if not res.ok then
            logger.warn("Resposta HTTP invalida ao buscar JWKS", { status = res.code })
            return errors.new("jwks_fetch_failed", `http_{res.code}`)
        end
        local rawBody = bufferOrArrayToString(res.body)
        local decodeOk, decoded = pcall(json.decode, rawBody)
        if not decodeOk then
            return errors.new("jwks_fetch_failed", "invalid_json")
        end
        local indexed = indexKeys(decoded)
        if not indexed or next(indexed) == nil then
            return errors.new("jwks_fetch_failed", "no_valid_es256_keys")
        end
        cachedKeys = indexed
        lastFetch = time.timestamp()
        return nil
    end

    return {
        getKey = function(kid: string, forceRefresh: boolean?): (Jwk?, errors.AppError?)
            local now = time.timestamp()
            local expired = (now - lastFetch) >= cacheTtlSeconds
            if lastFetch == 0 or expired or (forceRefresh and (now - lastFetch) >= minRefetchInterval) then
                local fetchErr = fetchJwks()
                if fetchErr and lastFetch == 0 then
                    return nil, fetchErr
                end
            end
            local key = cachedKeys[kid]
            if not key and not forceRefresh and (now - lastFetch) >= minRefetchInterval then
                local fetchErr = fetchJwks()
                if fetchErr then
                    return nil, fetchErr
                end
                key = cachedKeys[kid]
            end
            return key, nil
        end,
    }
end

-- Cria um provedor JWKS estatico (utilizado principalmente em testes unitarios).
function oidc.createStaticJwksProvider(keys: { Jwk }): JwksProvider
    local indexed: { [string]: Jwk } = {}
    for _, key in keys do
        indexed[key.kid] = key
    end
    return {
        getKey = function(kid: string): (Jwk?, errors.AppError?)
            return indexed[kid], nil
        end,
    }
end

local function audienceMatches(aud: any, expectedAud: string): boolean
    if type(aud) == "string" then
        return aud == expectedAud
    end
    if type(aud) == "table" then
        for _, entry in aud do
            if type(entry) == "string" and entry == expectedAud then
                return true
            end
        end
    end
    return false
end

local function splitJwt(token: string): (string?, string?, string?)
    local dot1 = string.find(token, ".", 1, true)
    if not dot1 then
        return nil, nil, nil
    end
    local dot2 = string.find(token, ".", dot1 + 1, true)
    if not dot2 then
        return nil, nil, nil
    end
    -- Rejeita tokens com mais de 3 segmentos
    if string.find(token, ".", dot2 + 1, true) then
        return nil, nil, nil
    end
    local headerB64 = string.sub(token, 1, dot1 - 1)
    local payloadB64 = string.sub(token, dot1 + 1, dot2 - 1)
    local sigB64 = string.sub(token, dot2 + 1)
    if #headerB64 == 0 or #payloadB64 == 0 or #sigB64 == 0 then
        return nil, nil, nil
    end
    return headerB64, payloadB64, sigB64
end

-- Valida integralmente um ID Token OpenID Connect:
--   1. Estrutura JWT (3 segmentos Base64url)
--   2. Header (alg == "ES256", kid string obrigatorio)
--   3. Assinatura criptografica ES256 contra a chave publica JWKS
--   4. Claims: iss, aud, exp, nbf, iat, sub, nonce (e azp quando aud e lista)
function oidc.validateIdToken(idToken: string, opts: ValidateOptions): (IdTokenClaims?, errors.AppError?)
    if type(idToken) ~= "string" or #idToken == 0 then
        return nil, errors.new("invalid_id_token", "empty_token")
    end

    local headerB64, payloadB64, sigB64 = splitJwt(idToken)
    if not headerB64 or not payloadB64 or not sigB64 then
        return nil, errors.new("invalid_id_token", "malformed_jwt")
    end

    local headerRaw = encoding.base64UrlDecodeString(headerB64)
    local payloadRaw = encoding.base64UrlDecodeString(payloadB64)
    local sigBuf = encoding.base64UrlDecode(sigB64)
    if not headerRaw or not payloadRaw or not sigBuf then
        return nil, errors.new("invalid_id_token", "invalid_base64url")
    end

    local headerOk, header = pcall(json.decode, headerRaw)
    local payloadOk, claims = pcall(json.decode, payloadRaw)
    if not headerOk or not payloadOk or type(header) ~= "table" or type(claims) ~= "table" then
        return nil, errors.new("invalid_id_token", "invalid_json")
    end

    -- Rejeita explicitamente "none", HS256, RS256 ou qualquer algoritmo diferente de ES256
    if header.alg ~= "ES256" then
        return nil, errors.new("invalid_id_token", "unsupported_alg")
    end
    if type(header.kid) ~= "string" or #header.kid == 0 then
        return nil, errors.new("invalid_id_token", "missing_kid")
    end

    -- Busca a chave publica pelo kid
    local jwk, jwksErr = opts.jwks_provider.getKey(header.kid, false)
    if jwksErr then
        return nil, jwksErr
    end
    if not jwk then
        return nil, errors.new("invalid_id_token", "unknown_kid")
    end

    local xBuf = encoding.base64UrlDecode(jwk.x)
    local yBuf = encoding.base64UrlDecode(jwk.y)
    if not xBuf or not yBuf or buffer.len(xBuf) ~= 32 or buffer.len(yBuf) ~= 32 then
        return nil, errors.new("invalid_id_token", "invalid_jwk_coordinates")
    end

    -- Verificacao criptografica da assinatura sobre "headerB64.payloadB64"
    local signingInput = `{headerB64}.{payloadB64}`
    if not es256.verifyRaw(signingInput, sigBuf, xBuf, yBuf) then
        return nil, errors.new("invalid_id_token", "invalid_signature")
    end

    -- Validacao das claims obrigatorias (OpenID Connect Core §3.1.3.7)
    if type(claims.iss) ~= "string" or claims.iss ~= opts.expected_issuer then
        return nil, errors.new("invalid_id_token", "invalid_issuer")
    end

    if not audienceMatches(claims.aud, opts.expected_audience) then
        return nil, errors.new("invalid_id_token", "invalid_audience")
    end

    if type(claims.aud) == "table" and #claims.aud > 1 then
        if claims.azp ~= opts.expected_audience then
            return nil, errors.new("invalid_id_token", "invalid_azp")
        end
    elseif claims.azp ~= nil and claims.azp ~= opts.expected_audience then
        return nil, errors.new("invalid_id_token", "invalid_azp")
    end

    if type(claims.sub) ~= "string" or #claims.sub == 0 then
        return nil, errors.new("invalid_id_token", "missing_sub")
    end

    local now = opts.now_unix or time.timestamp()
    local skew = opts.clock_skew_seconds or 60

    if type(claims.exp) ~= "number" or now >= (claims.exp + skew) then
        return nil, errors.new("invalid_id_token", "token_expired")
    end

    if claims.nbf ~= nil then
        if type(claims.nbf) ~= "number" or now < (claims.nbf - skew) then
            return nil, errors.new("invalid_id_token", "token_not_yet_valid")
        end
    end

    if claims.iat ~= nil then
        if type(claims.iat) ~= "number" or claims.iat > (now + skew) then
            return nil, errors.new("invalid_id_token", "invalid_iat")
        end
    end

    if type(claims.nonce) ~= "string" or not crypto_util.timingSafeEqual(claims.nonce, opts.expected_nonce) then
        return nil, errors.new("invalid_nonce", "nonce_mismatch")
    end

    return claims :: IdTokenClaims, nil
end

return oidc
