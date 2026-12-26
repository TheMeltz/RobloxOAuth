--!strict
-- Verificador de assinatura ECDSA P-256 com SHA-256 (ES256, JWS RFC 7518 §3.4).
--
-- Contexto (ADR AD-01):
--   O Zune 0.6.2 inclui ed25519 e mldsa em zune.crypto, mas nao inclui ECDSA P-256.
--   Como a verificacao de ID Token utiliza EXCLUSIVAMENTE dados publicos (x, y, r, s, msg),
--   nao ha segredos nem risco de vazamento por timing side-channel.
--   A aritmetica usa 16 limbs de 16 bits (inteiros exatos dentro de IEEE-754 double de 53 bits).
--   Este modulo e validado em testes contra assinaturas ES256 reais geradas pelo OpenSSL 3.5.

local crypto_util = require("./crypto_util")

local es256 = {}

-- Representacao: array Luau de 16 inteiros em [0, 65535], little-endian (limb 1 = bits 0..15).
type BigInt = { number }

type Point = {
    x: BigInt,
    y: BigInt,
    z: BigInt,
    inf: boolean,
}

local function bytesToBigInt(bytes: { number }): BigInt
    -- bytes eh big-endian, comprimento <= 32
    local padded = table.create(32, 0)
    local offset = 32 - #bytes
    for i = 1, #bytes do
        padded[offset + i] = bytes[i]
    end
    local out = table.create(16, 0)
    for i = 1, 16 do
        local hi = padded[32 - 2 * i + 1]
        local lo = padded[32 - 2 * i + 2]
        out[i] = hi * 256 + lo
    end
    return out
end

local function bufferToBigInt(buf: buffer): BigInt?
    local len = buffer.len(buf)
    if len ~= 32 then
        return nil
    end
    local out = table.create(16, 0)
    for i = 1, 16 do
        local hi = buffer.readu8(buf, 32 - 2 * i)
        local lo = buffer.readu8(buf, 32 - 2 * i + 1)
        out[i] = hi * 256 + lo
    end
    return out
end

local function bigIntToBuffer(a: BigInt): buffer
    local buf = buffer.create(32)
    for i = 1, 16 do
        local v = a[i]
        local hi = math.floor(v / 256)
        local lo = v % 256
        buffer.writeu8(buf, 32 - 2 * i, hi)
        buffer.writeu8(buf, 32 - 2 * i + 1, lo)
    end
    return buf
end

local function hexToBigInt(hex: string): BigInt
    local clean = (string.gsub(hex, "%s+", ""))
    assert(#clean == 64, "hex constant must be 64 chars")
    local bytes = table.create(32, 0)
    for i = 1, 32 do
        bytes[i] = tonumber(string.sub(clean, 2 * i - 1, 2 * i), 16) :: number
    end
    return bytesToBigInt(bytes)
end

-- Constantes oficiais da curva NIST P-256 (secp256r1 / prime256v1)
local P = hexToBigInt("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF")
local N = hexToBigInt("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")
local B = hexToBigInt("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B")
local GX = hexToBigInt("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296")
local GY = hexToBigInt("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")
local P_MINUS_2 = hexToBigInt("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFD")
local N_MINUS_2 = hexToBigInt("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC63254F")

local ZERO = hexToBigInt("0000000000000000000000000000000000000000000000000000000000000000")
local ONE = hexToBigInt("0000000000000000000000000000000000000000000000000000000000000001")

local function clone(a: BigInt): BigInt
    local r = table.create(16, 0)
    for i = 1, 16 do
        r[i] = a[i]
    end
    return r
end

local function isZero(a: BigInt): boolean
    for i = 1, 16 do
        if a[i] ~= 0 then
            return false
        end
    end
    return true
end

-- Retorna -1 se a < b, 0 se a == b, 1 se a > b
local function cmp(a: BigInt, b: BigInt): number
    for i = 16, 1, -1 do
        if a[i] < b[i] then
            return -1
        elseif a[i] > b[i] then
            return 1
        end
    end
    return 0
end

-- Soma com carry: devolve (soma mod 2^256, carry 0 ou 1)
local function addRaw(a: BigInt, b: BigInt): (BigInt, number)
    local r = table.create(16, 0)
    local carry = 0
    for i = 1, 16 do
        local s = a[i] + b[i] + carry
        if s >= 65536 then
            r[i] = s - 65536
            carry = 1
        else
            r[i] = s
            carry = 0
        end
    end
    return r, carry
end

-- Subtracao com borrow: devolve (a - b mod 2^256, borrow 0 ou 1)
local function subRaw(a: BigInt, b: BigInt): (BigInt, number)
    local r = table.create(16, 0)
    local borrow = 0
    for i = 1, 16 do
        local d = a[i] - b[i] - borrow
        if d < 0 then
            r[i] = d + 65536
            borrow = 1
        else
            r[i] = d
            borrow = 0
        end
    end
    return r, borrow
end

local function addMod(a: BigInt, b: BigInt, m: BigInt): BigInt
    local r, carry = addRaw(a, b)
    if carry == 1 or cmp(r, m) >= 0 then
        r = subRaw(r, m)
    end
    return r
end

local function subMod(a: BigInt, b: BigInt, m: BigInt): BigInt
    local r, borrow = subRaw(a, b)
    if borrow == 1 then
        r = addRaw(r, m)
    end
    return r
end

-- Desloca `a` 1 bit para a esquerda e reduz modulo `m`.
local function shl1Mod(a: BigInt, m: BigInt): BigInt
    return addMod(a, a, m)
end

-- Multiplicacao modular generica por double-and-add sobre bits de b (max 256 iteracoes).
-- Simples, 100% exata e facil de auditar (sem risco de overflow em double).
local function mulMod(a: BigInt, b: BigInt, m: BigInt): BigInt
    -- Reduz a mod m por seguranca
    local x = if cmp(a, m) >= 0 then subRaw(a, m) else clone(a)
    local acc = clone(ZERO)
    for i = 16, 1, -1 do
        local limb = b[i]
        for bit = 15, 0, -1 do
            acc = shl1Mod(acc, m)
            if bit32.extract(limb, bit) == 1 then
                acc = addMod(acc, x, m)
            end
        end
    end
    return acc
end

local function sqrMod(a: BigInt, m: BigInt): BigInt
    return mulMod(a, a, m)
end

local function powMod(base: BigInt, exp: BigInt, m: BigInt): BigInt
    local result = clone(ONE)
    local sq = clone(base)
    for i = 1, 16 do
        local limb = exp[i]
        for bit = 0, 15 do
            if bit32.extract(limb, bit) == 1 then
                result = mulMod(result, sq, m)
            end
            sq = sqrMod(sq, m)
        end
    end
    return result
end

local function invModP(a: BigInt): BigInt
    return powMod(a, P_MINUS_2, P)
end

local function invModN(a: BigInt): BigInt
    return powMod(a, N_MINUS_2, N)
end

local function reduceModN(a: BigInt): BigInt
    local r = clone(a)
    while cmp(r, N) >= 0 do
        r = subRaw(r, N)
    end
    return r
end

local function pointInfinity(): Point
    return { x = clone(ZERO), y = clone(ONE), z = clone(ZERO), inf = true }
end

local function pointFromAffine(x: BigInt, y: BigInt): Point
    return { x = clone(x), y = clone(y), z = clone(ONE), inf = false }
end

-- Verifica se (x, y) pertence a curva P-256: y^2 == x^3 - 3x + b (mod p)
local function isOnCurve(x: BigInt, y: BigInt): boolean
    if cmp(x, P) >= 0 or cmp(y, P) >= 0 then
        return false
    end
    local lhs = sqrMod(y, P)
    local x2 = sqrMod(x, P)
    local x3 = mulMod(x2, x, P)
    local threeX = addMod(addMod(x, x, P), x, P)
    local rhs = addMod(subMod(x3, threeX, P), B, P)
    return cmp(lhs, rhs) == 0
end

-- Duplicacao em coordenadas Jacobianas (a = -3)
local function pointDouble(pt: Point): Point
    if pt.inf or isZero(pt.y) then
        return pointInfinity()
    end
    local x1, y1, z1 = pt.x, pt.y, pt.z
    local delta = sqrMod(z1, P)
    local gamma = sqrMod(y1, P)
    local beta = mulMod(x1, gamma, P)
    local alpha1 = subMod(x1, delta, P)
    local alpha2 = addMod(x1, delta, P)
    local prod = mulMod(alpha1, alpha2, P)
    local alpha = addMod(addMod(prod, prod, P), prod, P) -- 3*(x1-z1^2)*(x1+z1^2)

    local beta4 = shl1Mod(shl1Mod(beta, P), P)
    local beta8 = shl1Mod(beta4, P)
    local x3 = subMod(sqrMod(alpha, P), beta8, P)

    local yPlusZ = addMod(y1, z1, P)
    local z3 = subMod(subMod(sqrMod(yPlusZ, P), gamma, P), delta, P)

    local gamma2 = sqrMod(gamma, P)
    local gamma2_8 = shl1Mod(shl1Mod(shl1Mod(gamma2, P), P), P)
    local y3 = subMod(mulMod(alpha, subMod(beta4, x3, P), P), gamma2_8, P)

    return { x = x3, y = y3, z = z3, inf = false }
end

-- Soma em coordenadas Jacobianas
local function pointAdd(p1: Point, p2: Point): Point
    if p1.inf then
        return p2
    end
    if p2.inf then
        return p1
    end

    local z1z1 = sqrMod(p1.z, P)
    local z2z2 = sqrMod(p2.z, P)
    local u1 = mulMod(p1.x, z2z2, P)
    local u2 = mulMod(p2.x, z1z1, P)
    local s1 = mulMod(p1.y, mulMod(p2.z, z2z2, P), P)
    local s2 = mulMod(p2.y, mulMod(p1.z, z1z1, P), P)

    if cmp(u1, u2) == 0 then
        if cmp(s1, s2) == 0 then
            return pointDouble(p1)
        end
        return pointInfinity()
    end

    local h = subMod(u2, u1, P)
    local twoH = shl1Mod(h, P)
    local i = sqrMod(twoH, P)
    local j = mulMod(h, i, P)
    local r = shl1Mod(subMod(s2, s1, P), P)
    local v = mulMod(u1, i, P)

    local x3 = subMod(subMod(sqrMod(r, P), j, P), shl1Mod(v, P), P)
    local s1j2 = shl1Mod(mulMod(s1, j, P), P)
    local y3 = subMod(mulMod(r, subMod(v, x3, P), P), s1j2, P)
    local zSum = addMod(p1.z, p2.z, P)
    local z3 = mulMod(subMod(subMod(sqrMod(zSum, P), z1z1, P), z2z2, P), h, P)

    return { x = x3, y = y3, z = z3, inf = false }
end

-- Calcula u1*G + u2*Q usando truque de Shamir (metade das duplicacoes).
local function mulAddPoints(u1: BigInt, g: Point, u2: BigInt, q: Point): Point
    local gPlusQ = pointAdd(g, q)
    local acc = pointInfinity()
    for i = 16, 1, -1 do
        local limb1 = u1[i]
        local limb2 = u2[i]
        for bit = 15, 0, -1 do
            acc = pointDouble(acc)
            local b1 = bit32.extract(limb1, bit)
            local b2 = bit32.extract(limb2, bit)
            if b1 == 1 and b2 == 1 then
                acc = pointAdd(acc, gPlusQ)
            elseif b1 == 1 then
                acc = pointAdd(acc, g)
            elseif b2 == 1 then
                acc = pointAdd(acc, q)
            end
        end
    end
    return acc
end

-- Verifica uma assinatura ES256 (raw R||S de 64 bytes) sobre `message` usando
-- as coordenadas publicas `xBytes` e `yBytes` (32 bytes cada) de uma chave EC P-256.
function es256.verifyRaw(message: string | buffer, signature64: buffer, xBytes: buffer, yBytes: buffer): boolean
    if buffer.len(signature64) ~= 64 then
        return false
    end
    local rBuf = buffer.create(32)
    local sBuf = buffer.create(32)
    buffer.copy(rBuf, 0, signature64, 0, 32)
    buffer.copy(sBuf, 0, signature64, 32, 32)

    local r = bufferToBigInt(rBuf)
    local s = bufferToBigInt(sBuf)
    local qx = bufferToBigInt(xBytes)
    local qy = bufferToBigInt(yBytes)
    if not r or not s or not qx or not qy then
        return false
    end

    -- 1. r e s devem estar em [1, n - 1]
    if isZero(r) or cmp(r, N) >= 0 or isZero(s) or cmp(s, N) >= 0 then
        return false
    end

    -- 2. Chave publica Q=(qx, qy) deve estar sobre a curva P-256
    if not isOnCurve(qx, qy) then
        return false
    end

    -- 3. Hash SHA-256 da mensagem reduzido mod n
    local digestBuf = crypto_util.sha256(message)
    local zRaw = bufferToBigInt(digestBuf)
    if not zRaw then
        return false
    end
    local z = reduceModN(zRaw)

    -- 4. u1 = z * s^-1 mod n ; u2 = r * s^-1 mod n
    local w = invModN(s)
    local u1 = mulMod(z, w, N)
    local u2 = mulMod(r, w, N)

    -- 5. R = u1*G + u2*Q
    local gPt = pointFromAffine(GX, GY)
    local qPt = pointFromAffine(qx, qy)
    local rPt = mulAddPoints(u1, gPt, u2, qPt)
    if rPt.inf or isZero(rPt.z) then
        return false
    end

    -- 6. Converter R para afim: x = X * Z^-2 mod p
    local zInv = invModP(rPt.z)
    local zInv2 = sqrMod(zInv, P)
    local xAffine = mulMod(rPt.x, zInv2, P)
    local v = reduceModN(xAffine)

    -- 7. Comparar v com r em tempo constante
    return crypto_util.timingSafeEqual(bigIntToBuffer(v), bigIntToBuffer(r))
end

return es256
