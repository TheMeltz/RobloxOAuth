--!strict
-- Cliente OAuth 2.0 para os endpoints oficiais do Roblox.
-- Suporta construcao da URL de authorize, troca de code com PKCE,
-- renovacao com refresh token e revogacao de tokens.

local httpClient = require("@zune/net/http/client")
local json = zune.serde.json

local configMod = require("./config")
local encoding = require("./encoding")
local errors = require("./errors")
local logger = require("./logger")
local pkce = require("./pkce")
local tokens = require("./tokens")

export type HttpRequestFn = (
    url: string,
    opts: {
        method: string,
        headers: { [string]: string },
        body: string?,
        timeout: number?,
    }
) -> (boolean, { ok: boolean, code: number, body: string })

local oauth = {}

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

local function defaultHttpRequest(
    url: string,
    opts: {
        method: string,
        headers: { [string]: string },
        body: string?,
        timeout: number?,
    }
): (boolean, { ok: boolean, code: number, body: string })
    local ok, res = pcall(httpClient.request, url, {
        method = opts.method,
        headers = opts.headers,
        body = opts.body,
        timeout = opts.timeout or 15,
    })
    if not ok then
        return false, { ok = false, code = 0, body = "" }
    end
    return true, {
        ok = res.ok,
        code = res.code,
        body = bufferOrArrayToString(res.body),
    }
end

-- Monta a URL completa para redirecionar o navegador ate o Roblox.
function oauth.buildAuthorizeUrl(cfg: configMod.Config, authParams: pkce.AuthorizationParams): string
    local query = encoding.formEncode({
        client_id = cfg.client_id,
        redirect_uri = cfg.redirect_uri,
        scope = cfg.scope_string,
        response_type = "code",
        state = authParams.state,
        nonce = authParams.nonce,
        code_challenge = authParams.code_challenge,
        code_challenge_method = authParams.code_challenge_method,
    }, {
        "client_id",
        "redirect_uri",
        "scope",
        "response_type",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
    })
    return `{cfg.authorization_endpoint}?{query}`
end

local function parseTokenResponse(
    httpOk: boolean,
    res: { ok: boolean, code: number, body: string },
    context: string
): (tokens.TokenResponsePayload?, errors.AppError?)
    if not httpOk then
        logger.error("Falha de rede em chamada OAuth", { context = context })
        return nil, errors.new("network_error", context)
    end

    local decodeOk, decoded = pcall(json.decode, res.body)
    if not res.ok then
        local oauthErr = if decodeOk and type(decoded) == "table" then decoded.error else nil
        local oauthDesc = if decodeOk and type(decoded) == "table" then decoded.error_description else nil
        logger.warn("Endpoint OAuth retornou erro", {
            context = context,
            status = res.code,
            oauth_error = oauthErr,
        })
        if context == "refresh" then
            if type(oauthErr) == "string" and #oauthErr > 0 then
                return nil, errors.new("refresh_failed", oauthErr)
            end
            return nil, errors.new("refresh_failed", `http_{res.code}`)
        end
        return nil, errors.fromOAuthError(oauthErr, oauthDesc)
    end

    if not decodeOk or type(decoded) ~= "table" then
        logger.warn("Resposta JSON invalida do endpoint de tokens", { context = context })
        return nil, errors.new("token_exchange_failed", "invalid_json")
    end

    if type(decoded.access_token) ~= "string" or #decoded.access_token == 0 then
        logger.warn("access_token ausente na resposta OAuth", { context = context })
        return nil, errors.new("token_exchange_failed", "missing_access_token")
    end

    return {
        access_token = decoded.access_token,
        refresh_token = if type(decoded.refresh_token) == "string" then decoded.refresh_token else nil,
        id_token = if type(decoded.id_token) == "string" then decoded.id_token else nil,
        token_type = if type(decoded.token_type) == "string" then decoded.token_type else "Bearer",
        scope = if type(decoded.scope) == "string" then decoded.scope else nil,
        expires_in = if type(decoded.expires_in) == "number" then decoded.expires_in else nil,
    }, nil
end

-- Troca o authorization code (validade de 1 minuto, uso unico) por tokens,
-- enviando code_verifier (PKCE) e client_secret exclusivamente pelo backend.
function oauth.exchangeCode(
    cfg: configMod.Config,
    code: string,
    codeVerifier: string,
    requestFn: HttpRequestFn?
): (tokens.TokenResponsePayload?, errors.AppError?)
    local body = encoding.formEncode({
        grant_type = "authorization_code",
        code = code,
        redirect_uri = cfg.redirect_uri,
        code_verifier = codeVerifier,
        client_id = cfg.client_id,
        client_secret = cfg.client_secret,
    }, {
        "grant_type",
        "code",
        "redirect_uri",
        "code_verifier",
        "client_id",
        "client_secret",
    })

    local doRequest = requestFn or defaultHttpRequest
    local ok, res = doRequest(cfg.token_endpoint, {
        method = "POST",
        headers = {
            ["Content-Type"] = "application/x-www-form-urlencoded",
            ["Accept"] = "application/json",
        },
        body = body,
        timeout = 15,
    })

    return parseTokenResponse(ok, res, "exchange")
end

-- Renova o access token utilizando o refresh token atual.
function oauth.refreshToken(
    cfg: configMod.Config,
    refreshToken: string,
    requestFn: HttpRequestFn?
): (tokens.TokenResponsePayload?, errors.AppError?)
    local body = encoding.formEncode({
        grant_type = "refresh_token",
        refresh_token = refreshToken,
        client_id = cfg.client_id,
        client_secret = cfg.client_secret,
    }, {
        "grant_type",
        "refresh_token",
        "client_id",
        "client_secret",
    })

    local doRequest = requestFn or defaultHttpRequest
    local ok, res = doRequest(cfg.token_endpoint, {
        method = "POST",
        headers = {
            ["Content-Type"] = "application/x-www-form-urlencoded",
            ["Accept"] = "application/json",
        },
        body = body,
        timeout = 15,
    })

    return parseTokenResponse(ok, res, "refresh")
end

-- Revoga um refresh_token (ou access_token) no endpoint oficial do Roblox.
function oauth.revokeToken(
    cfg: configMod.Config,
    tokenValue: string,
    requestFn: HttpRequestFn?
): (boolean, errors.AppError?)
    local body = encoding.formEncode({
        token = tokenValue,
        client_id = cfg.client_id,
        client_secret = cfg.client_secret,
    }, {
        "token",
        "client_id",
        "client_secret",
    })

    local doRequest = requestFn or defaultHttpRequest
    local ok, res = doRequest(cfg.revocation_endpoint, {
        method = "POST",
        headers = {
            ["Content-Type"] = "application/x-www-form-urlencoded",
            ["Accept"] = "application/json",
        },
        body = body,
        timeout = 15,
    })

    if not ok then
        logger.warn("Falha de rede ao revogar token no Roblox")
        return false, errors.new("revoke_failed", "network_error")
    end
    if not res.ok then
        logger.warn("Endpoint de revogacao retornou erro", { status = res.code })
        return false, errors.new("revoke_failed", `http_{res.code}`)
    end
    return true, nil
end

return oauth
