--!strict
-- Utilitarios de codificacao: Base64 URL-safe (RFC 4648 §5), Hex,
-- application/x-www-form-urlencoded e parser de query string.

local b64 = zune.serde.base64

local encoding = {}

function encoding.base64Encode(input: string | buffer): string
    local len = if type(input) == "buffer" then buffer.len(input) else #input
    if len == 0 then
        return ""
    end
    local dest = buffer.create(b64.calcSize(len))
    local written = b64.encode(dest, 0, input, 0, len)
    return buffer.readstring(dest, 0, written)
end

function encoding.base64Decode(input: string): buffer?
    if #input == 0 then
        return buffer.create(0)
    end
    local maxLen = (#input * 3) // 4 + 4
    local dest = buffer.create(maxLen)
    local ok, written = pcall(b64.decode, dest, 0, input, 0, #input)
    if not ok then
        return nil
    end
    local out = buffer.create(written)
    buffer.copy(out, 0, dest, 0, written)
    return out
end

-- Base64 URL-safe sem padding ('='), conforme exigido por PKCE (RFC 7636) e JWT (RFC 7515).
function encoding.base64UrlEncode(input: string | buffer): string
    local standard = encoding.base64Encode(input)
    local urlSafe = string.gsub(standard, "+", "-")
    urlSafe = string.gsub(urlSafe, "/", "_")
    urlSafe = string.gsub(urlSafe, "=+$", "")
    return urlSafe
end

function encoding.base64UrlDecode(input: string): buffer?
    if #input == 0 then
        return buffer.create(0)
    end
    -- Rejeita caracteres fora do alfabeto Base64url (sem padding)
    if string.find(input, "[^A-Za-z0-9_%-]") then
        return nil
    end
    local rem = #input % 4
    if rem == 1 then
        return nil
    end
    local std = string.gsub(input, "-", "+")
    std = string.gsub(std, "_", "/")
    if rem == 2 then
        std ..= "=="
    elseif rem == 3 then
        std ..= "="
    end
    return encoding.base64Decode(std)
end

function encoding.base64UrlDecodeString(input: string): string?
    local buf = encoding.base64UrlDecode(input)
    if not buf then
        return nil
    end
    return buffer.tostring(buf)
end

function encoding.toHex(input: string | buffer): string
    local buf = if type(input) == "buffer" then input else buffer.fromstring(input)
    local len = buffer.len(buf)
    local out = table.create(len)
    for i = 0, len - 1 do
        out[i + 1] = string.format("%02x", buffer.readu8(buf, i))
    end
    return table.concat(out)
end

-- Percent-encoding conforme RFC 3986 (unreserved: A-Z a-z 0-9 - . _ ~)
function encoding.urlEncode(value: string): string
    return (string.gsub(value, "[^A-Za-z0-9%-%.%_%~]", function(ch)
        return string.format("%%%02X", string.byte(ch))
    end))
end

function encoding.urlDecode(value: string): string
    local withSpaces = string.gsub(value, "+", " ")
    return (string.gsub(withSpaces, "%%(%x%x)", function(hex)
        return string.char(tonumber(hex, 16) :: number)
    end))
end

-- Monta string ordenada em formato query / application/x-www-form-urlencoded.
function encoding.formEncode(params: { [string]: string }, keyOrder: { string }?): string
    local keys: { string }
    if keyOrder then
        keys = keyOrder
    else
        keys = {}
        for k in params do
            table.insert(keys, k)
        end
        table.sort(keys)
    end

    local parts: { string } = {}
    for _, key in keys do
        local val = params[key]
        if val ~= nil then
            table.insert(parts, `{encoding.urlEncode(key)}={encoding.urlEncode(val)}`)
        end
    end
    return table.concat(parts, "&")
end

-- Faz parse de uma query string (sem o '?' inicial) em um dicionario chave -> valor.
function encoding.parseQuery(queryString: string?): { [string]: string }
    local result: { [string]: string } = {}
    if not queryString or #queryString == 0 then
        return result
    end
    local cleaned = if string.sub(queryString, 1, 1) == "?" then string.sub(queryString, 2) else queryString
    for pair in string.gmatch(cleaned, "[^&]+") do
        local eq = string.find(pair, "=", 1, true)
        if eq then
            local key = encoding.urlDecode(string.sub(pair, 1, eq - 1))
            local val = encoding.urlDecode(string.sub(pair, eq + 1))
            if #key > 0 then
                result[key] = val
            end
        elseif #pair > 0 then
            result[encoding.urlDecode(pair)] = ""
        end
    end
    return result
end

return encoding
