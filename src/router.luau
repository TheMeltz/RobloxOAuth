--!strict
-- Roteador HTTP da aplicacao:
--   GET  /                    -> Interface web (public/index.html)
--   GET  /styles.css          -> Estilos (public/styles.css)
--   GET  /app.js              -> JS da interface (public/app.js)
--   GET  /auth/login          -> Inicia Authorization Code + PKCE (S256)
--   GET  /callback            -> Valida state, troca code, valida ID token (ES256), cria sessao
--   POST /auth/logout         -> Encerra sessao local (?revoke=true tambem revoga no Roblox)
--   GET  /api/session         -> Estado da sessao (sem expor tokens!)
--   GET  /api/userinfo        -> Reconsulta /oauth/v1/userinfo no backend
--   POST /api/token/refresh   -> Renova access token (e rotaciona refresh token)

local io = zune.io
local time = zune.time

local configMod = require("./config")
local social = require("./social")
local encoding = require("./encoding")
local errors = require("./errors")
local http_server = require("./http_server")
local http_util = require("./http_util")
local logger = require("./logger")
local oauth = require("./oauth")
local oidc = require("./oidc")
local pkce = require("./pkce")
local sessions = require("./sessions")
local tokens = require("./tokens")
local userinfo = require("./userinfo")

local SESSION_COOKIE_NAME = "roblox_demo_session"
local ATTEMPT_COOKIE_NAME = "roblox_oauth_attempt"

export type Dependencies = {
    config: configMod.Config,
    store: sessions.Store,
    jwks_provider: oidc.JwksProvider,
    oauth_request: oauth.HttpRequestFn?,
    public_dir: string?,
}

local router = {}

local function readStaticFile(baseDir: string, filename: string): string?
    local path = `{baseDir}/{filename}`
    local cwd = io.cwd()
    local ok, file = pcall(function()
        return cwd:openFile(path, { mode = "r" })
    end)
    if not ok or not file then
        return nil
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
        return nil
    end
    return content
end

local function redirectWithError(err: errors.AppError, cookiesToClear: { string }?): http_util.HttpResponse
    local query = encoding.formEncode({
        error = err.code,
        message = err.message,
    }, { "error", "message" })
    return http_util.redirect(`/?{query}`, cookiesToClear, 302)
end

-- Verificacao simples de origem (CSRF defense-in-depth em POSTs)
local function isAllowedOrigin(req: http_server.HttpRequest, cfg: configMod.Config): boolean
    local origin = http_util.getHeader(req.headers, "Origin")
    if not origin or #origin == 0 then
        -- Clientes CLI/curl locais podem omitir Origin; navegadores sempre enviam em POST cross-origin
        return true
    end
    local host = http_util.getHeader(req.headers, "Host")
    if origin == cfg.app_origin then
        return true
    end
    if host and (origin == `http://{host}` or origin == `https://{host}`) then
        return true
    end
    return false
end

local function buildPublicSessionPayload(session: sessions.LocalSession)
    local now = time.timestamp()
    return {
        authenticated = true,
        identity_validated = session.identity_validated,
        sub = session.sub,
        profile = session.profile,
        scope = session.token_set.scope,
        session_expires_in = math.max(0, session.expires_at - now),
        access_token_expires_in = tokens.secondsUntilExpiry(session.token_set, now),
        has_refresh_token = session.token_set.refresh_token ~= nil,
        refresh_count = session.token_set.refresh_count,
    }
end

function router.createHandler(deps: Dependencies): (req: http_server.HttpRequest) -> http_util.HttpResponse
    local cfg = deps.config
    local store = deps.store
    local jwksProvider = deps.jwks_provider
    local publicDir = deps.public_dir or "public"

    local function handleLogin(): http_util.HttpResponse
        local authParams = pkce.createAuthorizationParams()
        local attempt = store:createAttempt(authParams)
        local authorizeUrl = oauth.buildAuthorizeUrl(cfg, authParams)

        local attemptCookie = http_util.formatSetCookie(ATTEMPT_COOKIE_NAME, attempt.attempt_id, {
            http_only = true,
            secure = cfg.cookie_secure,
            same_site = "Lax",
            path = "/",
            max_age = cfg.oauth_attempt_ttl_seconds,
        })

        logger.info("Iniciando fluxo OAuth 2.0 + PKCE (S256)", {
            scope = cfg.scope_string,
        })
        return http_util.redirect(authorizeUrl, { attemptCookie }, 302)
    end

    local function handleCallback(req: http_server.HttpRequest): http_util.HttpResponse
        local query = encoding.parseQuery(req.query)
        local cookies = http_util.parseCookies(http_util.getHeader(req.headers, "Cookie"))
        local attemptId = cookies[ATTEMPT_COOKIE_NAME]
        local clearAttemptCookie = http_util.clearCookie(ATTEMPT_COOKIE_NAME, cfg.cookie_secure)

        -- 1. Trata erros ou cancelamentos devolvidos diretamente pelo Roblox
        if query.error and #query.error > 0 then
            store:consumeAttempt(attemptId, query.state)
            local appErr = errors.fromOAuthError(query.error, query.error_description)
            logger.warn("Autorizacao interrompida pelo Roblox", { error_code = appErr.code })
            return redirectWithError(appErr, { clearAttemptCookie })
        end

        -- 2. Consome a tentativa e valida `state` em tempo constante
        local attempt, stateErr = store:consumeAttempt(attemptId, query.state)
        if not attempt or stateErr then
            local appErr = stateErr or errors.new("invalid_state")
            logger.warn("Falha ao validar tentativa/state no callback", { error_code = appErr.code })
            return redirectWithError(appErr, { clearAttemptCookie })
        end

        -- 3. Verifica presenca do authorization code
        local code = query.code
        if not code or #code == 0 then
            return redirectWithError(errors.new("missing_code"), { clearAttemptCookie })
        end

        -- 4. Troca imediata do code (validade de 1 minuto) com PKCE code_verifier + client_secret
        local tokenPayload, tokenErr = oauth.exchangeCode(cfg, code, attempt.code_verifier, deps.oauth_request)
        if not tokenPayload or tokenErr then
            local appErr = tokenErr or errors.new("token_exchange_failed")
            return redirectWithError(appErr, { clearAttemptCookie })
        end

        -- 5. Validacao OpenID Connect completa do ID token (assinatura ES256 + claims + nonce)
        if not tokenPayload.id_token or #tokenPayload.id_token == 0 then
            logger.warn("ID token ausente na resposta (verifique escopo openid)")
            return redirectWithError(errors.new("invalid_id_token", "missing_id_token"), { clearAttemptCookie })
        end

        local claims, oidcErr = oidc.validateIdToken(tokenPayload.id_token, {
            expected_issuer = cfg.issuer,
            expected_audience = cfg.client_id,
            expected_nonce = attempt.nonce,
            clock_skew_seconds = cfg.jwt_clock_skew_seconds,
            jwks_provider = jwksProvider,
        })
        if not claims or oidcErr then
            local appErr = oidcErr or errors.new("invalid_id_token")
            logger.warn("ID token rejeitado na validacao OIDC", {
                error_code = appErr.code,
                reason = appErr.details,
            })
            return redirectWithError(appErr, { clearAttemptCookie })
        end

        -- 6. Consulta o perfil em /oauth/v1/userinfo usando o access token (apenas no backend)
        local profile, profileErr = userinfo.fetchProfile(cfg, tokenPayload.access_token, deps.oauth_request)
        if not profile or profileErr then
            -- Fallback apenas com o `sub` ja criptograficamente validado se userinfo falhar?
            -- Melhor informar erro amigavel para nao exibir perfil incompleto sem aviso.
            local appErr = profileErr or errors.new("userinfo_failed")
            return redirectWithError(appErr, { clearAttemptCookie })
        end

        -- Garante consistencia entre `sub` do ID token validado e `sub` retornado por userinfo
        if profile.sub ~= claims.sub then
            logger.warn("Divergencia de sub entre id_token e userinfo")
            return redirectWithError(errors.new("invalid_id_token", "sub_mismatch"), { clearAttemptCookie })
        end

        -- 7. Cria sessao local opaca independente dos tokens OAuth
        local tokenSet = tokens.fromResponse(tokenPayload, cfg.scope_string)
        local session = store:createSession(profile, tokenSet)

        local sessionCookie = http_util.formatSetCookie(SESSION_COOKIE_NAME, session.session_id, {
            http_only = true,
            secure = cfg.cookie_secure,
            same_site = "Lax",
            path = "/",
            max_age = cfg.session_ttl_seconds,
        })

        logger.info("Sessao local criada apos validacao OIDC", {
            sub = profile.sub,
            scope = tokenSet.scope,
        })
        return http_util.redirect("/", { clearAttemptCookie, sessionCookie }, 302)
    end

    local function handleGetSession(req: http_server.HttpRequest): http_util.HttpResponse
        local cookies = http_util.parseCookies(http_util.getHeader(req.headers, "Cookie"))
        local session = store:getSession(cookies[SESSION_COOKIE_NAME])
        if not session then
            return http_util.json(200, { authenticated = false })
        end
        return http_util.json(200, buildPublicSessionPayload(session))
    end

    local function refreshSessionTokens(
        session: sessions.LocalSession
    ): (boolean, boolean, errors.AppError?)
        local currentRefresh = session.token_set.refresh_token
        if not currentRefresh or #currentRefresh == 0 then
            return false, false, errors.new("refresh_failed", "missing_refresh_token")
        end

        local newPayload, refreshErr = oauth.refreshToken(cfg, currentRefresh, deps.oauth_request)
        if not newPayload or refreshErr then
            return false, false, refreshErr or errors.new("refresh_failed")
        end

        local updatedSet, rotated = tokens.applyRefresh(session.token_set, newPayload)
        store:updateSessionTokens(session.session_id, updatedSet)
        logger.info("Access token renovado com sucesso", {
            sub = session.sub,
            rotated_refresh_token = rotated,
            refresh_count = updatedSet.refresh_count,
        })
        return true, rotated, nil
    end

    local function handleUserinfo(req: http_server.HttpRequest): http_util.HttpResponse
        local cookies = http_util.parseCookies(http_util.getHeader(req.headers, "Cookie"))
        local session = store:getSession(cookies[SESSION_COOKIE_NAME])
        if not session then
            local appErr = errors.new("not_authenticated")
            return http_util.json(appErr.status, errors.toPublicPayload(appErr))
        end

        -- Se o access token estiver expirado e houver refresh token, renova antes
        if tokens.isAccessTokenExpired(session.token_set) and session.token_set.refresh_token then
            local ok, _rotated, refreshErr = refreshSessionTokens(session)
            if not ok and refreshErr then
                store:deleteSession(session.session_id)
                local clearCookie = http_util.clearCookie(SESSION_COOKIE_NAME, cfg.cookie_secure)
                return http_util.json(refreshErr.status, errors.toPublicPayload(refreshErr), nil, { clearCookie })
            end
        end

        local profile, profileErr = userinfo.fetchProfile(cfg, session.token_set.access_token, deps.oauth_request)
        if not profile or profileErr then
            local appErr = profileErr or errors.new("userinfo_failed")
            return http_util.json(appErr.status, errors.toPublicPayload(appErr))
        end

        if not store:updateSessionProfile(session.session_id, profile) then
            local appErr = errors.new("invalid_id_token", "sub_changed")
            return http_util.json(appErr.status, errors.toPublicPayload(appErr))
        end

        return http_util.json(200, {
            profile = profile,
            sub = profile.sub,
        })
    end

    local function handleSocial(req: http_server.HttpRequest): http_util.HttpResponse
        local cookies = http_util.parseCookies(http_util.getHeader(req.headers, "Cookie"))
        local session = store:getSession(cookies[SESSION_COOKIE_NAME])
        if not session then
            local appErr = errors.new("not_authenticated")
            return http_util.json(appErr.status, errors.toPublicPayload(appErr))
        end

        local result, socialErr = social.fetchProfiles(
            session.sub,
            session.token_set.access_token,
            session.token_set.scope
        )
        if not result or socialErr then
            local appErr = socialErr or errors.new("network_error", "social")
            return http_util.json(appErr.status, errors.toPublicPayload(appErr))
        end
        return http_util.json(200, result)
    end

    local function handleTokenRefresh(req: http_server.HttpRequest): http_util.HttpResponse
        if not isAllowedOrigin(req, cfg) then
            local appErr = errors.new("invalid_origin")
            return http_util.json(appErr.status, errors.toPublicPayload(appErr))
        end

        local cookies = http_util.parseCookies(http_util.getHeader(req.headers, "Cookie"))
        local session = store:getSession(cookies[SESSION_COOKIE_NAME])
        if not session then
            local appErr = errors.new("not_authenticated")
            return http_util.json(appErr.status, errors.toPublicPayload(appErr))
        end

        local ok, rotated, refreshErr = refreshSessionTokens(session)
        if not ok then
            local appErr = refreshErr or errors.new("refresh_failed")
            -- Em caso de falha de renovacao, encerra a sessao local para evitar estado inconsistente
            store:deleteSession(session.session_id)
            local clearCookie = http_util.clearCookie(SESSION_COOKIE_NAME, cfg.cookie_secure)
            return http_util.json(appErr.status, errors.toPublicPayload(appErr), nil, { clearCookie })
        end

        return http_util.json(200, {
            refreshed = true,
            rotated_refresh_token = rotated,
            access_token_expires_in = tokens.secondsUntilExpiry(session.token_set),
            refresh_count = session.token_set.refresh_count,
        })
    end

    local function handleLogout(req: http_server.HttpRequest): http_util.HttpResponse
        if not isAllowedOrigin(req, cfg) then
            local appErr = errors.new("invalid_origin")
            return http_util.json(appErr.status, errors.toPublicPayload(appErr))
        end

        local query = encoding.parseQuery(req.query)
        local shouldRevoke = (query.revoke == "true" or query.revoke == "1")
        local cookies = http_util.parseCookies(http_util.getHeader(req.headers, "Cookie"))
        local removed = store:deleteSession(cookies[SESSION_COOKIE_NAME])

        local clearSessionCookie = http_util.clearCookie(SESSION_COOKIE_NAME, cfg.cookie_secure)
        local clearAttemptCookie = http_util.clearCookie(ATTEMPT_COOKIE_NAME, cfg.cookie_secure)

        local revoked = false
        local warning: string? = nil

        if shouldRevoke and removed then
            local tokenToRevoke = removed.token_set.refresh_token or removed.token_set.access_token
            local ok, revokeErr = oauth.revokeToken(cfg, tokenToRevoke, deps.oauth_request)
            if ok then
                revoked = true
                logger.info("Sessao local encerrada e tokens revogados no Roblox", { sub = removed.sub })
            else
                warning = if revokeErr then revokeErr.message else errors.getMessageForCode("revoke_failed")
            end
        elseif removed then
            logger.info("Sessao local encerrada (sem revogacao remota)", { sub = removed.sub })
        end

        return http_util.json(200, {
            logged_out = true,
            revoked = revoked,
            warning = warning,
        }, nil, { clearSessionCookie, clearAttemptCookie })
    end

    return function(req: http_server.HttpRequest): http_util.HttpResponse
        local method = req.method
        local path = req.path

        -- Arquivos estaticos da interface
        if method == "GET" and (path == "/" or path == "/index.html") then
            local html = readStaticFile(publicDir, "index.html")
            if not html then
                return http_util.text(404, "Arquivo index.html nao encontrado.")
            end
            return http_util.text(200, html, "text/html; charset=utf-8", { ["Cache-Control"] = "no-store" })
        elseif method == "GET" and path == "/styles.css" then
            local css = readStaticFile(publicDir, "styles.css")
            if not css then
                return http_util.text(404, "Arquivo styles.css nao encontrado.")
            end
            return http_util.text(200, css, "text/css; charset=utf-8")
        elseif method == "GET" and path == "/app.js" then
            local js = readStaticFile(publicDir, "app.js")
            if not js then
                return http_util.text(404, "Arquivo app.js nao encontrado.")
            end
            return http_util.text(200, js, "application/javascript; charset=utf-8")
        end

        -- Rotas de autenticacao e API
        if path == "/auth/login" then
            if method ~= "GET" then
                return http_util.text(405, "Method Not Allowed")
            end
            return handleLogin()
        elseif path == "/callback" then
            if method ~= "GET" then
                return http_util.text(405, "Method Not Allowed")
            end
            return handleCallback(req)
        elseif path == "/auth/logout" then
            if method ~= "POST" then
                return http_util.text(405, "Method Not Allowed")
            end
            return handleLogout(req)
        elseif path == "/api/session" then
            if method ~= "GET" then
                return http_util.text(405, "Method Not Allowed")
            end
            return handleGetSession(req)
        elseif path == "/api/userinfo" then
            if method ~= "GET" then
                return http_util.text(405, "Method Not Allowed")
            end
            return handleUserinfo(req)
        elseif path == "/api/social" then
            if method ~= "GET" then
                return http_util.text(405, "Method Not Allowed")
            end
            return handleSocial(req)
        elseif path == "/api/token/refresh" then
            if method ~= "POST" then
                return http_util.text(405, "Method Not Allowed")
            end
            return handleTokenRefresh(req)
        end

        return http_util.json(404, {
            error = "not_found",
            message = "Rota nao encontrada.",
        })
    end
end

return router
