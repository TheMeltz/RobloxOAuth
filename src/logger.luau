--!strict
-- Logger estruturado com redacao automatica de segredos e tokens.

local logger = {}

local SENSITIVE_KEYS: { [string]: boolean } = {
    client_secret = true,
    access_token = true,
    refresh_token = true,
    id_token = true,
    token = true,
    code = true,
    code_verifier = true,
    authorization = true,
    cookie = true,
    ["set-cookie"] = true,
    password = true,
    secret = true,
}

local function redactValue(key: string, value: any): any
    local lowerKey = string.lower(key)
    if SENSITIVE_KEYS[lowerKey] then
        return "[REDACTED]"
    end
    if type(value) == "table" then
        local out: { [any]: any } = {}
        for k, v in value do
            out[k] = redactValue(tostring(k), v)
        end
        return out
    end
    if type(value) == "string" then
        -- Redige cabecalhos Bearer ou tokens longos acidentais
        if string.match(value, "^[Bb]earer%s+") then
            return "Bearer [REDACTED]"
        end
        return value
    end
    return value
end

local function formatFields(fields: { [string]: any }?): string
    if not fields then
        return ""
    end
    local safe: { [string]: any } = {}
    for k, v in fields do
        safe[k] = redactValue(k, v)
    end
    local ok, encoded = pcall(zune.serde.json.encode, safe)
    if ok then
        return " " .. encoded
    end
    return ""
end

local function emit(level: string, message: string, fields: { [string]: any }?)
    local now = zune.time.date.now():toIsoDate()
    print(`[{now}] [{level}] {message}{formatFields(fields)}`)
end

function logger.info(message: string, fields: { [string]: any }?)
    emit("INFO", message, fields)
end

function logger.warn(message: string, fields: { [string]: any }?)
    emit("WARN", message, fields)
end

function logger.error(message: string, fields: { [string]: any }?)
    emit("ERROR", message, fields)
end

function logger.redactTable(fields: { [string]: any }): { [string]: any }
    local out: { [string]: any } = {}
    for k, v in fields do
        out[k] = redactValue(k, v)
    end
    return out
end

return logger
