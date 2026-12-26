--!strict
-- Erros estruturados da aplicacao com mensagens seguras para o navegador.
-- Detalhes internos e segredos nunca sao enviados diretamente ao cliente.

export type AppError = {
    code: string,
    message: string,
    status: number,
    details: string?,
}

local errors = {}

local FRIENDLY_MESSAGES: { [string]: { status: number, message: string } } = {
    access_denied = {
        status = 403,
        message = "Autorizacao negada no Roblox. Nenhum dado foi acessado.",
    },
    invalid_request = {
        status = 400,
        message = "Requisicao invalida recebida durante o fluxo OAuth.",
    },
    invalid_state = {
        status = 400,
        message = "Falha na verificacao de seguranca (state invalido ou expirado). Tente entrar novamente.",
    },
    missing_attempt = {
        status = 400,
        message = "Tentativa de login nao encontrada ou expirada. Inicie o fluxo novamente pela pagina inicial.",
    },
    missing_code = {
        status = 400,
        message = "Codigo de autorizacao ausente no retorno do Roblox.",
    },
    invalid_grant = {
        status = 400,
        message = "O codigo de autorizacao expirou, ja foi utilizado ou falhou na verificacao PKCE.",
    },
    redirect_uri_mismatch = {
        status = 400,
        message = "Redirect URI divergente da configuracao cadastrada no Creator Dashboard.",
    },
    insufficient_scope = {
        status = 403,
        message = "Permissoes (escopos) insuficientes para acessar as informacoes de perfil solicitadas.",
    },
    unauthorized_client = {
        status = 401,
        message = "Cliente OAuth nao autorizado. Verifique Client ID, Client Secret e configuracoes no Creator Dashboard.",
    },
    token_exchange_failed = {
        status = 502,
        message = "Nao foi possivel trocar o codigo de autorizacao por tokens no Roblox.",
    },
    invalid_id_token = {
        status = 401,
        message = "O ID token retornado pelo Roblox nao passou na validacao de seguranca OpenID Connect.",
    },
    invalid_nonce = {
        status = 401,
        message = "O nonce do ID token nao corresponde a tentativa de autenticacao atual.",
    },
    jwks_fetch_failed = {
        status = 502,
        message = "Nao foi possivel obter as chaves publicas (JWKS) do Roblox para validar o ID token.",
    },
    userinfo_failed = {
        status = 502,
        message = "Nao foi possivel consultar o perfil do usuario no Roblox.",
    },
    token_expired = {
        status = 401,
        message = "O access token expirou. Renove a sessao ou faca login novamente.",
    },
    refresh_failed = {
        status = 401,
        message = "Nao foi possivel renovar a sessao com o refresh token atual. Faca login novamente.",
    },
    revoke_failed = {
        status = 502,
        message = "A sessao local foi encerrada, mas houve falha ao revogar o token no Roblox.",
    },
    not_authenticated = {
        status = 401,
        message = "Voce precisa entrar com Roblox para acessar este recurso.",
    },
    network_error = {
        status = 502,
        message = "Falha de comunicacao com os endpoints do Roblox. Tente novamente em instantes.",
    },
    invalid_origin = {
        status = 403,
        message = "Requisicao bloqueada por protecao CSRF (origem invalida).",
    },
    internal_error = {
        status = 500,
        message = "Ocorreu um erro interno inesperado.",
    },
}

function errors.new(code: string, details: string?, customStatus: number?): AppError
    local preset = FRIENDLY_MESSAGES[code] or FRIENDLY_MESSAGES.internal_error
    return {
        code = if FRIENDLY_MESSAGES[code] then code else "internal_error",
        message = preset.message,
        status = customStatus or preset.status,
        details = details,
    }
end

function errors.fromOAuthError(oauthCode: string?, description: string?): AppError
    local normalized = string.lower(oauthCode or "")
    local lowerDesc = string.lower(description or "")

    if normalized == "access_denied" then
        return errors.new("access_denied", description)
    elseif normalized == "invalid_grant" then
        if string.find(lowerDesc, "redirect", 1, true) then
            return errors.new("redirect_uri_mismatch", description)
        end
        return errors.new("invalid_grant", description)
    elseif normalized == "invalid_scope" or normalized == "insufficient_scope" then
        return errors.new("insufficient_scope", description)
    elseif normalized == "invalid_client" or normalized == "unauthorized_client" then
        return errors.new("unauthorized_client", description)
    elseif normalized == "invalid_request" then
        if string.find(lowerDesc, "redirect", 1, true) then
            return errors.new("redirect_uri_mismatch", description)
        end
        return errors.new("invalid_request", description)
    end

    return errors.new("token_exchange_failed", description or oauthCode)
end

function errors.toPublicPayload(err: AppError): { error: string, message: string }
    return {
        error = err.code,
        message = err.message,
    }
end

function errors.getMessageForCode(code: string): string
    local preset = FRIENDLY_MESSAGES[code]
    if preset then
        return preset.message
    end
    return FRIENDLY_MESSAGES.internal_error.message
end

return errors
