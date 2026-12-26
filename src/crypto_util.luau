--!strict
-- Primitivas criptograficas apoiadas diretamente no zune.crypto.

local crypto = zune.crypto
local encoding = require("./encoding")

local crypto_util = {}

-- Gera `byteCount` bytes criptograficamente aleatorios usando o CSPRNG do Zune.
function crypto_util.randomBytes(byteCount: number): buffer
    assert(byteCount > 0 and byteCount <= 1024, "byteCount must be between 1 and 1024")
    local buf = buffer.create(byteCount)
    crypto.random.fill(buf, 0, byteCount)
    return buf
end

-- Gera um token opaco aleatorio em Base64 URL-safe sem padding.
function crypto_util.randomToken(byteCount: number): string
    return encoding.base64UrlEncode(crypto_util.randomBytes(byteCount))
end

-- Calcula SHA-256 e devolve o digest binario (32 bytes).
function crypto_util.sha256(input: string | buffer): buffer
    local hasher = crypto.createHash("sha256")
    hasher:update(input)
    return hasher:digest("binary")
end

-- Calcula SHA-256 e devolve em hexadecimal minusculo.
function crypto_util.sha256Hex(input: string | buffer): string
    local hasher = crypto.createHash("sha256")
    hasher:update(input)
    return hasher:digest("hex")
end

-- Comparacao em tempo constante (evita timing attacks em state, nonce, tokens).
function crypto_util.timingSafeEqual(a: string | buffer, b: string | buffer): boolean
    local lenA = if type(a) == "buffer" then buffer.len(a) else #a
    local lenB = if type(b) == "buffer" then buffer.len(b) else #b
    if lenA ~= lenB then
        return false
    end
    return crypto.timingSafeEql(a, b)
end

-- Mascaramento seguro para logs (nunca exibe o valor completo).
function crypto_util.fingerprint(value: string?): string
    if not value or #value == 0 then
        return "<empty>"
    end
    local hash = crypto_util.sha256Hex(value)
    return `sha256:{string.sub(hash, 1, 8)}...`
end

return crypto_util
