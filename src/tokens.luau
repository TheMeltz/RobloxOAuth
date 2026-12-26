--!strict
-- Gerenciamento do ciclo de vida dos tokens OAuth 2.0 (sempre no backend).

local time = zune.time

export type TokenSet = {
    access_token: string,
    refresh_token: string?,
    id_token: string?,
    token_type: string,
    scope: string,
    expires_at: number,
    issued_at: number,
    refresh_count: number,
}

export type TokenResponsePayload = {
    access_token: string,
    refresh_token: string?,
    id_token: string?,
    token_type: string?,
    scope: string?,
    expires_in: number?,
}

local tokens = {}

-- Margem de seguranca em segundos antes da expiracao real do access token.
local EXPIRY_BUFFER_SECONDS = 15

function tokens.fromResponse(payload: TokenResponsePayload, fallbackScope: string, nowUnix: number?): TokenSet
    local now = nowUnix or time.timestamp()
    local expiresIn = if type(payload.expires_in) == "number" and payload.expires_in > 0
        then math.floor(payload.expires_in)
        else 900
    return {
        access_token = payload.access_token,
        refresh_token = payload.refresh_token,
        id_token = payload.id_token,
        token_type = payload.token_type or "Bearer",
        scope = payload.scope or fallbackScope,
        expires_at = now + expiresIn,
        issued_at = now,
        refresh_count = 0,
    }
end

function tokens.secondsUntilExpiry(set: TokenSet, nowUnix: number?): number
    local now = nowUnix or time.timestamp()
    return math.max(0, set.expires_at - now)
end

function tokens.isAccessTokenExpired(set: TokenSet, nowUnix: number?, bufferSeconds: number?): boolean
    local now = nowUnix or time.timestamp()
    local margin = bufferSeconds or EXPIRY_BUFFER_SECONDS
    return now >= (set.expires_at - margin)
end

-- Aplica a resposta de renovacao substituindo imediatamente o access token
-- e rotacionando o refresh token quando um novo for emitido pelo servidor.
-- Retorna (novo TokenSet, houveRotacaoDoRefreshToken).
function tokens.applyRefresh(current: TokenSet, payload: TokenResponsePayload, nowUnix: number?): (TokenSet, boolean)
    local now = nowUnix or time.timestamp()
    local expiresIn = if type(payload.expires_in) == "number" and payload.expires_in > 0
        then math.floor(payload.expires_in)
        else 900

    local newRefresh = payload.refresh_token
    local rotated = false
    if type(newRefresh) == "string" and #newRefresh > 0 then
        rotated = (newRefresh ~= current.refresh_token)
    else
        newRefresh = current.refresh_token
    end

    return {
        access_token = payload.access_token,
        refresh_token = newRefresh,
        id_token = payload.id_token or current.id_token,
        token_type = payload.token_type or current.token_type,
        scope = payload.scope or current.scope,
        expires_at = now + expiresIn,
        issued_at = now,
        refresh_count = current.refresh_count + 1,
    }, rotated
end

return tokens
