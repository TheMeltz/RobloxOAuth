--!strict
-- Armazenamento temporario em memoria para:
--   1. Tentativas de autorizacao OAuth pendentes (state, nonce, code_verifier)
--   2. Sessoes locais autenticadas (vinculadas ao usuario e aos tokens no backend)
--
-- Limitacao deliberada: dados em memoria nao sobrevivem a reinicializacao do processo.

local time = zune.time

local crypto_util = require("./crypto_util")
local errors = require("./errors")
local pkce = require("./pkce")
local tokens = require("./tokens")
local userinfo = require("./userinfo")

export type OAuthAttempt = {
    attempt_id: string,
    state: string,
    nonce: string,
    code_verifier: string,
    created_at: number,
    expires_at: number,
}

export type LocalSession = {
    session_id: string,
    sub: string,
    profile: userinfo.UserProfile,
    token_set: tokens.TokenSet,
    created_at: number,
    expires_at: number,
    last_accessed_at: number,
    identity_validated: boolean,
}

export type Store = {
    createAttempt: (self: Store, params: pkce.AuthorizationParams, nowUnix: number?) -> OAuthAttempt,
    consumeAttempt: (
        self: Store,
        attemptId: string?,
        returnedState: string?,
        nowUnix: number?
    ) -> (OAuthAttempt?, errors.AppError?),
    createSession: (
        self: Store,
        profile: userinfo.UserProfile,
        tokenSet: tokens.TokenSet,
        nowUnix: number?
    ) -> LocalSession,
    getSession: (self: Store, sessionId: string?, nowUnix: number?) -> LocalSession?,
    updateSessionTokens: (self: Store, sessionId: string, tokenSet: tokens.TokenSet, nowUnix: number?) -> boolean,
    updateSessionProfile: (self: Store, sessionId: string, profile: userinfo.UserProfile, nowUnix: number?) -> boolean,
    deleteSession: (self: Store, sessionId: string?) -> LocalSession?,
    cleanupExpired: (self: Store, nowUnix: number?) -> (number, number),
    counts: (self: Store) -> (number, number),
}

local sessions = {}

function sessions.createStore(sessionTtlSeconds: number, attemptTtlSeconds: number): Store
    local attempts: { [string]: OAuthAttempt } = {}
    local activeSessions: { [string]: LocalSession } = {}

    local function countMap(map: { [any]: any }): number
        local n = 0
        for _ in map do
            n += 1
        end
        return n
    end

    local store: Store = {
        createAttempt = function(_self: Store, params: pkce.AuthorizationParams, nowUnix: number?): OAuthAttempt
            local now = nowUnix or time.timestamp()
            local attemptId = crypto_util.randomToken(32)
            local attempt: OAuthAttempt = {
                attempt_id = attemptId,
                state = params.state,
                nonce = params.nonce,
                code_verifier = params.code_verifier,
                created_at = now,
                expires_at = now + attemptTtlSeconds,
            }
            attempts[attemptId] = attempt
            return attempt
        end,

        -- Consome a tentativa de forma atomica (uso unico), mesmo em caso de state invalido.
        consumeAttempt = function(
            _self: Store,
            attemptId: string?,
            returnedState: string?,
            nowUnix: number?
        ): (OAuthAttempt?, errors.AppError?)
            local now = nowUnix or time.timestamp()
            if not attemptId or #attemptId == 0 then
                return nil, errors.new("missing_attempt", "missing_attempt_cookie")
            end

            local attempt = attempts[attemptId]
            attempts[attemptId] = nil -- uso unico garantido

            if not attempt then
                return nil, errors.new("missing_attempt", "attempt_not_found")
            end
            if now >= attempt.expires_at then
                return nil, errors.new("invalid_state", "attempt_expired")
            end
            if not returnedState or #returnedState == 0 then
                return nil, errors.new("invalid_state", "missing_state")
            end
            if not crypto_util.timingSafeEqual(attempt.state, returnedState) then
                return nil, errors.new("invalid_state", "state_mismatch")
            end
            return attempt, nil
        end,

        createSession = function(
            _self: Store,
            profile: userinfo.UserProfile,
            tokenSet: tokens.TokenSet,
            nowUnix: number?
        ): LocalSession
            local now = nowUnix or time.timestamp()
            local sessionId = crypto_util.randomToken(32)
            local session: LocalSession = {
                session_id = sessionId,
                sub = profile.sub,
                profile = profile,
                token_set = tokenSet,
                created_at = now,
                expires_at = now + sessionTtlSeconds,
                last_accessed_at = now,
                identity_validated = true,
            }
            activeSessions[sessionId] = session
            return session
        end,

        getSession = function(_self: Store, sessionId: string?, nowUnix: number?): LocalSession?
            if not sessionId or #sessionId == 0 then
                return nil
            end
            local now = nowUnix or time.timestamp()
            local session = activeSessions[sessionId]
            if not session then
                return nil
            end
            if now >= session.expires_at then
                activeSessions[sessionId] = nil
                return nil
            end
            session.last_accessed_at = now
            return session
        end,

        updateSessionTokens = function(
            _self: Store,
            sessionId: string,
            tokenSet: tokens.TokenSet,
            nowUnix: number?
        ): boolean
            local session = activeSessions[sessionId]
            if not session then
                return false
            end
            session.token_set = tokenSet
            session.last_accessed_at = nowUnix or time.timestamp()
            return true
        end,

        updateSessionProfile = function(
            _self: Store,
            sessionId: string,
            profile: userinfo.UserProfile,
            nowUnix: number?
        ): boolean
            local session = activeSessions[sessionId]
            if not session then
                return false
            end
            -- Mantem `sub` imutavel como chave estavel da identidade
            if profile.sub ~= session.sub then
                return false
            end
            session.profile = profile
            session.last_accessed_at = nowUnix or time.timestamp()
            return true
        end,

        deleteSession = function(_self: Store, sessionId: string?): LocalSession?
            if not sessionId or #sessionId == 0 then
                return nil
            end
            local existing = activeSessions[sessionId]
            activeSessions[sessionId] = nil
            return existing
        end,

        cleanupExpired = function(_self: Store, nowUnix: number?): (number, number)
            local now = nowUnix or time.timestamp()
            local removedAttempts = 0
            for id, attempt in attempts do
                if now >= attempt.expires_at then
                    attempts[id] = nil
                    removedAttempts += 1
                end
            end
            local removedSessions = 0
            for id, session in activeSessions do
                if now >= session.expires_at then
                    activeSessions[id] = nil
                    removedSessions += 1
                end
            end
            return removedAttempts, removedSessions
        end,

        counts = function(_self: Store): (number, number)
            return countMap(attempts), countMap(activeSessions)
        end,
    }

    return store
end

return sessions
