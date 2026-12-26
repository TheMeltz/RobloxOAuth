--!strict
-- Ponto de entrada da aplicacao Roblox OAuth 2.0 (Luau + Zune).

local task = zune.task
local process = zune.process

local config = require("./config")
local http_server = require("./http_server")
local logger = require("./logger")
local oidc = require("./oidc")
local router = require("./router")
local sessions = require("./sessions")

local cfg, err = config.load(".env")
if not cfg then
    logger.error(err or "Erro ao carregar configuracoes.")
    process.exit(1)
end

local store = sessions.createStore(cfg.session_ttl_seconds, cfg.oauth_attempt_ttl_seconds)
local jwksProvider = oidc.createJwksProvider(cfg.jwks_uri, cfg.jwks_cache_ttl_seconds)

local handler = router.createHandler({
    config = cfg,
    store = store,
    jwks_provider = jwksProvider,
    public_dir = "public",
})

-- Limpeza periodica de tentativas OAuth e sessoes locais expiradas
task.spawn(function()
    while true do
        task.wait(60)
        local removedAttempts, removedSessions = store:cleanupExpired()
        if removedAttempts > 0 or removedSessions > 0 then
            logger.info("Limpeza de registros expirados", {
                removed_attempts = removedAttempts,
                removed_sessions = removedSessions,
            })
        end
    end
end)

local stopServer = http_server.serve({
    host = cfg.host,
    port = cfg.port,
    max_uri_size = 8192,
    handler = handler,
})

process.onSignal("INT", function()
    logger.info("Encerrando servidor...")
    stopServer()
    process.exit(0)
end)

process.onSignal("TERM", function()
    logger.info("Encerrando servidor...")
    stopServer()
    process.exit(0)
end)

logger.info("Servidor Roblox OAuth 2.0 iniciado", {
    url = cfg.app_origin,
    listen = `{cfg.host}:{cfg.port}`,
    redirect_uri = cfg.redirect_uri,
    scope = cfg.scope_string,
    cookie_secure = cfg.cookie_secure,
})

-- Mantem o loop de eventos vivo
while true do
    task.wait(3600)
end
