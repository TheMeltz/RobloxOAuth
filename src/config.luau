--!strict
-- Carregamento de configuracoes via .env e variaveis de ambiente.
-- Valores reais do processo tem precedencia sobre o arquivo .env.

local io = zune.io
local process = zune.process

export type Config = {
    client_id: string,
    client_secret: string,
    redirect_uri: string,
    host: string,
    port: number,
    scopes: { string },
    scope_string: string,
    cookie_secure: boolean,
    session_ttl_seconds: number,
    oauth_attempt_ttl_seconds: number,
    jwks_cache_ttl_seconds: number,
    jwt_clock_skew_seconds: number,
    -- Endpoints oficiais verificados em /.well-known/openid-configuration
    issuer: string,
    authorization_endpoint: string,
    token_endpoint: string,
    revocation_endpoint: string,
    userinfo_endpoint: string,
    jwks_uri: string,
    -- Origem esperada da aplicacao (ex: http://localhost:3000)
    app_origin: string,
}

local config = {}

local function trim(str: string): string
    return (string.gsub(str, "^%s*(.-)%s*$", "%1"))
end

local function unquote(str: string): string
    local len = #str
    if len >= 2 then
        local first = string.sub(str, 1, 1)
        local last = string.sub(str, len, len)
        if (first == '"' and last == '"') or (first == "'" and last == "'") then
            return string.sub(str, 2, len - 1)
        end
    end
    return str
end

-- Faz parse de conteudo .env em um mapa chave -> valor.
function config.parseEnvContent(content: string): { [string]: string }
    local map: { [string]: string } = {}
    for line in string.gmatch(content .. "\n", "([^\r\n]*)\r?\n") do
        local stripped = trim(line)
        if #stripped == 0 or string.sub(stripped, 1, 1) == "#" then
            continue
        end
        if string.sub(stripped, 1, 7) == "export " then
            stripped = trim(string.sub(stripped, 8))
        end
        local eq = string.find(stripped, "=", 1, true)
        if not eq then
            continue
        end
        local key = trim(string.sub(stripped, 1, eq - 1))
        local rawVal = trim(string.sub(stripped, eq + 1))
        if #key > 0 then
            map[key] = unquote(rawVal)
        end
    end
    return map
end

local function readEnvFile(path: string): { [string]: string }
    local cwd = io.cwd()
    local ok, file = pcall(function()
        return cwd:openFile(path, { mode = "r" })
    end)
    if not ok or not file then
        return {}
    end
    local readOk, content = pcall(function()
        local size = file:size()
        if size == 0 then
            return ""
        end
        local buf = buffer.create(size)
        local got = file:readPositional(0, buf, 0, size)
        return buffer.readstring(buf, 0, got)
    end)
    pcall(file.close, file)
    if not readOk then
        return {}
    end
    return config.parseEnvContent(content)
end

local function parseBoolean(value: string?, defaultVal: boolean): boolean
    if not value or #value == 0 then
        return defaultVal
    end
    local lower = string.lower(trim(value))
    if lower == "true" or lower == "1" or lower == "yes" then
        return true
    elseif lower == "false" or lower == "0" or lower == "no" then
        return false
    end
    return defaultVal
end

local function parsePositiveInt(value: string?, defaultVal: number): number
    if not value or #value == 0 then
        return defaultVal
    end
    local num = tonumber(trim(value))
    if not num or num <= 0 or num ~= math.floor(num) then
        return defaultVal
    end
    return num
end

local function parseScopes(raw: string?): { string }
    local src = if raw and #trim(raw) > 0 then raw else "openid profile"
    local list: { string } = {}
    local seen: { [string]: boolean } = {}
    for scope in string.gmatch(src, "%S+") do
        if not seen[scope] then
            seen[scope] = true
            table.insert(list, scope)
        end
    end
    -- Garante que 'openid' esteja presente para que o id_token seja emitido.
    if not seen["openid"] then
        table.insert(list, 1, "openid")
    end
    return list
end

local function deriveOrigin(redirectUri: string, host: string, port: number): string
    local scheme, authority = string.match(redirectUri, "^(https?)://([^/%?#]+)")
    if scheme and authority then
        return `{scheme}://{authority}`
    end
    return `http://{host}:{port}`
end

function config.load(envFilePath: string?): (Config?, string?)
    local fileVars = readEnvFile(envFilePath or ".env")
    local envVars = process.env

    local function get(name: string): string?
        local procVal = envVars[name]
        if procVal ~= nil and #trim(procVal) > 0 then
            return trim(procVal)
        end
        local fileVal = fileVars[name]
        if fileVal ~= nil and #trim(fileVal) > 0 then
            return trim(fileVal)
        end
        return nil
    end

    local clientId = get("ROBLOX_CLIENT_ID")
    local clientSecret = get("ROBLOX_CLIENT_SECRET")
    local port = parsePositiveInt(get("PORT"), 3000)
    local host = get("HOST") or "127.0.0.1"
    local redirectUri = get("ROBLOX_REDIRECT_URI") or `http://localhost:{port}/callback`

    if not clientId or clientId == "seu_client_id_aqui" then
        return nil, "ROBLOX_CLIENT_ID nao configurado. Copie .env.example para .env e preencha suas credenciais."
    end
    if not clientSecret or clientSecret == "seu_client_secret_aqui" then
        return nil, "ROBLOX_CLIENT_SECRET nao configurado. Copie .env.example para .env e preencha suas credenciais."
    end
    if not string.match(redirectUri, "^https?://") then
        return nil, "ROBLOX_REDIRECT_URI deve comecar com http:// ou https://."
    end

    local scopes = parseScopes(get("ROBLOX_SCOPES"))

    return {
        client_id = clientId,
        client_secret = clientSecret,
        redirect_uri = redirectUri,
        host = host,
        port = port,
        scopes = scopes,
        scope_string = table.concat(scopes, " "),
        cookie_secure = parseBoolean(get("COOKIE_SECURE"), false),
        session_ttl_seconds = parsePositiveInt(get("SESSION_TTL_SECONDS"), 3600),
        oauth_attempt_ttl_seconds = parsePositiveInt(get("OAUTH_ATTEMPT_TTL_SECONDS"), 300),
        jwks_cache_ttl_seconds = parsePositiveInt(get("JWKS_CACHE_TTL_SECONDS"), 3600),
        jwt_clock_skew_seconds = parsePositiveInt(get("JWT_CLOCK_SKEW_SECONDS"), 60),
        issuer = "https://apis.roblox.com/oauth/",
        authorization_endpoint = "https://apis.roblox.com/oauth/v1/authorize",
        token_endpoint = "https://apis.roblox.com/oauth/v1/token",
        revocation_endpoint = "https://apis.roblox.com/oauth/v1/token/revoke",
        userinfo_endpoint = "https://apis.roblox.com/oauth/v1/userinfo",
        jwks_uri = "https://apis.roblox.com/oauth/v1/certs",
        app_origin = deriveOrigin(redirectUri, host, port),
    }, nil
end

return config
