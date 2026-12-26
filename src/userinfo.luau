--!strict
-- Integracao com GET https://apis.roblox.com/oauth/v1/userinfo.

local httpClient = require("@zune/net/http/client")
local json = zune.serde.json

local configMod = require("./config")
local errors = require("./errors")
local logger = require("./logger")
local oauth = require("./oauth")

export type UserProfile = {
    sub: string,
    username: string?,
    display_name: string?,
    picture: string?,
    profile_url: string?,
    created_at: number?,
}

local userinfo = {}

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

local function defaultGet(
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

local function nonEmptyString(value: any): string?
    if type(value) == "string" and #value > 0 then
        return value
    end
    return nil
end

-- Normaliza o JSON retornado por /userinfo, tratando campos opcionais como nil.
-- O identificador estavel e sempre `sub`.
function userinfo.normalizeProfile(raw: any): (UserProfile?, errors.AppError?)
    if type(raw) ~= "table" then
        return nil, errors.new("userinfo_failed", "invalid_payload")
    end
    local sub = nonEmptyString(raw.sub)
    if not sub then
        return nil, errors.new("userinfo_failed", "missing_sub")
    end
    return {
        sub = sub,
        username = nonEmptyString(raw.preferred_username),
        display_name = nonEmptyString(raw.nickname) or nonEmptyString(raw.name),
        picture = nonEmptyString(raw.picture),
        profile_url = nonEmptyString(raw.profile),
        created_at = if type(raw.created_at) == "number" then raw.created_at else nil,
    }, nil
end

function userinfo.fetchProfile(
    cfg: configMod.Config,
    accessToken: string,
    requestFn: oauth.HttpRequestFn?
): (UserProfile?, errors.AppError?)
    local doRequest = requestFn or defaultGet
    local ok, res = doRequest(cfg.userinfo_endpoint, {
        method = "GET",
        headers = {
            ["Authorization"] = `Bearer {accessToken}`,
            ["Accept"] = "application/json",
        },
        body = nil,
        timeout = 15,
    })

    if not ok then
        logger.warn("Falha de rede ao consultar userinfo")
        return nil, errors.new("network_error", "userinfo")
    end

    if res.code == 401 then
        logger.warn("Access token rejeitado em userinfo", { status = res.code })
        return nil, errors.new("token_expired", "userinfo_401")
    end
    if res.code == 403 then
        logger.warn("Escopo insuficiente em userinfo", { status = res.code })
        return nil, errors.new("insufficient_scope", "userinfo_403")
    end
    if not res.ok then
        logger.warn("Erro inesperado em userinfo", { status = res.code })
        return nil, errors.new("userinfo_failed", `http_{res.code}`)
    end

    local decodeOk, decoded = pcall(json.decode, res.body)
    if not decodeOk then
        return nil, errors.new("userinfo_failed", "invalid_json")
    end
    return userinfo.normalizeProfile(decoded)
end

return userinfo
