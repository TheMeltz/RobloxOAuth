--!strict
-- Demonstracao minimalista do escopo `user.social:read`.
-- Consulta GET https://apis.roblox.com/cloud/v2/users/{userId}
-- e extrai apenas o campo `socialNetworkProfiles`.

local httpClient = require("@zune/net/http/client")
local json = zune.serde.json

local encoding = require("./encoding")
local errors = require("./errors")
local logger = require("./logger")

export type SocialEntry = {
    network: string,
    handle: string,
}

export type SocialResult = {
    has_scope: boolean,
    visibility: string?,
    profiles: { SocialEntry },
    message: string?,
}

local social = {}

local SOCIAL_FIELDS: { { key: string, label: string } } = {
    { key = "twitter", label = "Twitter / X" },
    { key = "youtube", label = "YouTube" },
    { key = "twitch", label = "Twitch" },
    { key = "facebook", label = "Facebook" },
    { key = "guilded", label = "Guilded" },
}

local function bodyToString(body: (buffer | BufferArray)?): string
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

local function hasSocialScope(scopeString: string): boolean
    for scope in string.gmatch(scopeString, "%S+") do
        if scope == "user.social:read" then
            return true
        end
    end
    return false
end

function social.fetchProfiles(
    userId: string,
    accessToken: string,
    grantedScope: string
): (SocialResult?, errors.AppError?)
    if not hasSocialScope(grantedScope) then
        return {
            has_scope = false,
            visibility = nil,
            profiles = {},
            message = "O escopo user.social:read nao foi concedido nesta sessao.",
        }, nil
    end

    local url = `https://apis.roblox.com/cloud/v2/users/{encoding.urlEncode(userId)}`
    local ok, res = pcall(httpClient.request, url, {
        method = "GET",
        headers = {
            ["Authorization"] = `Bearer {accessToken}`,
            ["Accept"] = "application/json",
        },
        timeout = 10,
    })

    if not ok then
        logger.warn("Falha de rede ao consultar user.social:read")
        return nil, errors.new("network_error", "social")
    end
    if res.code == 401 then
        return nil, errors.new("token_expired", "social_401")
    end
    if res.code == 403 then
        return nil, errors.new("insufficient_scope", "social_403")
    end
    if not res.ok then
        return nil, errors.new("network_error", `social_{res.code}`)
    end

    local decodeOk, decoded = pcall(json.decode, bodyToString(res.body))
    if not decodeOk or type(decoded) ~= "table" then
        return nil, errors.new("network_error", "social_invalid_json")
    end

    local snp = if type(decoded.socialNetworkProfiles) == "table" then decoded.socialNetworkProfiles else {}
    local visibility = if type(snp.visibility) == "string" then snp.visibility else nil

    local profiles: { SocialEntry } = {}
    for _, field in SOCIAL_FIELDS do
        local value = snp[field.key]
        if type(value) == "string" and #value > 0 then
            table.insert(profiles, {
                network = field.label,
                handle = value,
            })
        end
    end

    return {
        has_scope = true,
        visibility = visibility,
        profiles = profiles,
        message = if #profiles == 0
            then "Escopo ativo! Nenhuma rede social vinculada a esta conta."
            else nil,
    }, nil
end

return social
