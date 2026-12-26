# Arquitetura e Diagnóstico Técnico — Roblox OAuth 2.0 com Luau + Zune

Este documento registra os achados da investigação técnica, as decisões arquiteturais e as limitações reais identificadas na stack **Luau + Zune** durante a construção desta demonstração.

## 1. Diagnóstico do Ambiente e da Stack

| Componente | Versão verificada | Observações |
| --- | --- | --- |
| **Zune** | `0.6.2` (`x86_64-linux-gnu`, `io_uring`) | Runtime Luau escrito em Zig, com CLI integrada (`run`, `watch`, `test`, `bundle`). |
| **Luau** | `0.751` | Embarcado no Zune. |
| **HTTP Client** | `@zune/net/http/client` | Suporta HTTPS com TLS nativo (`zune.crypto.tls`). Usado para falar com os endpoints do Roblox. |
| **HTTP Server** | `zune.net.openSocket` + `zune.net.http.parseRequestHead` | Wrapper próprio em `src/http_server.luau` (veja decisão **AD-02** abaixo). |
| **JSON** | `zune.serde.json` | Encode/decode nativos com suporte a `preserve_null`. |
| **Base64** | `zune.serde.base64` | Base64 padrão; `src/encoding.luau` converte para **Base64 URL-safe sem padding** (RFC 4648 §5). |
| **Hashing / CSPRNG** | `zune.crypto.createHash("sha256")`, `zune.crypto.random.fill`, `zune.crypto.timingSafeEql` | Suficientes para PKCE S256, `state`, `nonce`, ID de sessão e comparação em tempo constante. |
| **Testes** | `@zune/testing` | Executor nativo via `zune test`. |

## 2. Diagnóstico do Provedor Roblox (OpenID Connect)

Consulta direta ao documento de descoberta oficial:
`GET https://apis.roblox.com/oauth/.well-known/openid-configuration`

Valores efetivamente retornados pelo servidor oficial do Roblox:

- `issuer`: `https://apis.roblox.com/oauth/`
- `authorization_endpoint`: `https://apis.roblox.com/oauth/v1/authorize`
- `token_endpoint`: `https://apis.roblox.com/oauth/v1/token`
- `revocation_endpoint`: `https://apis.roblox.com/oauth/v1/token/revoke`
- `userinfo_endpoint`: `https://apis.roblox.com/oauth/v1/userinfo`
- `jwks_uri`: `https://apis.roblox.com/oauth/v1/certs`
- `id_token_signing_alg_values_supported`: `["ES256"]`
- `code_challenge_methods_supported`: `["S256"]`
- `token_endpoint_auth_methods_supported`: `["client_secret_post", "client_secret_basic"]`
- `scopes_supported`: `["openid", "profile", "email", "verification", "credentials", "age", "premium", "roles", "attributes"]`

A chave pública em `https://apis.roblox.com/oauth/v1/certs` é do tipo:

- `kty`: `"EC"`
- `crv`: `"P-256"`
- `alg`: `"ES256"`
- `use`: `"sig"`
- `kid`, `x`, `y` (coordenadas em Base64 URL-safe)

> **Observação importante:** O OAuth 2.0 do Roblox continua em evolução; por isso o `kid` das chaves públicas é rotacionado periodicamente. A aplicação nunca fixa uma chave estática em código — ela busca e armazena em cache o JWKS de `https://apis.roblox.com/oauth/v1/certs` e recarrega se um `kid` desconhecido aparecer (com proteção contra rajadas).

## 3. Decisões Arquiteturais (ADRs)

### AD-01 — Verificação criptográfica de `id_token` (`ES256`) em Luau puro

- **Problema:** O Zune `0.6.2` expõe `ed25519` e `mldsa` em `zune.crypto`, mas **não** expõe verificação nativa para **ECDSA P-256 (`ES256`)**, que é o único algoritmo declarado pelo Roblox em `id_token_signing_alg_values_supported`.
- **Alternativas avaliadas:**
  1. *Ignorar a assinatura do JWT*: **rejeitado** — viola diretamente a segurança do OpenID Connect.
  2. *Usar `zune.c` (FFI) para chamar OpenSSL `libcrypto`*: depende de ABI/biblioteca instalada no SO (dificulta reprodução em Windows/macOS/distros diferentes) e exige cola C complexa.
  3. *Implementar outro servidor/helper em Node.js ou Python*: **rejeitado** — viola a premissa da stack Luau + Zune.
  4. *Implementar verificação `ES256` em Luau puro (`src/es256.luau`)*:
     - **Apenas verificação de chave pública**: não existem segredos nem chaves privadas envolvidas (sem risco de vazamento por canal lateral de temporização).
     - Utiliza `zune.crypto.createHash("sha256")` para o resumo da mensagem e `zune.crypto.timingSafeEql` para comparação final.
     - Aritmética inteira exata de 256 bits sobre a curva NIST P-256 (limbs de 16 bits, evitando qualquer perda de precisão em IEEE-754 double).
     - Valida explicitamente: `r, s ∈ [1, n-1]`, coordenadas `x, y ∈ [0, p-1]`, ponto `Q = (x, y)` pertencente à curva `y² ≡ x³ - 3x + b (mod p)`, `R = u1·G + u2·Q ≠ O`, e `R.x mod n == r`.
     - **Validada na suíte de testes contra assinaturas `ES256` reais geradas pelo OpenSSL 3.5.**
- **Recomendação para produção:** Se no futuro o Zune passar a incluir `ECDSA P-256` nativo em `zune.crypto`, substitua `src/es256.luau` pela primitiva nativa. Em sistemas de produção com alto risco, prefira sempre bibliotecas criptográficas auditadas (OpenSSL, BoringSSL, ring, etc.).

### AD-02 — Wrapper HTTP/1.1 nativo sobre `zune.net` (`src/http_server.luau`)

- **Problema:** No código-fonte do Zune `0.6.2` (`@zune/net/http/server.luau`), a constante `local URI_LIMIT = 256` é fixa e **não** é configurável em `ServeOptions`.
- **Impacto real:** A URL de callback do Roblox (`/callback?code=...&state=...`) frequentemente ultrapassa 256 bytes, o que faria o servidor padrão responder `414 URI Too Large` e quebrar o login real.
- **Solução:** Implementar um servidor HTTP/1.1 minimalista diretamente sobre `zune.net.openSocket` e `zune.net.http.parseRequestHead` (nativos do Zune), definindo `maxUri = 8192`, `maxHeaders = 100`, `maxHeaderSize = 8192` e limite de corpo configurável. Zero dependências externas.

### AD-03 — Separação estrita entre tokens OAuth e sessão local

- **Cookie de sessão:** Opaco, gerado com 32 bytes do CSPRNG (`zune.crypto.random.fill`), codificado em Base64 URL-safe.
- **Tokens (`access_token`, `refresh_token`, `id_token`):** Ficam exclusivamente no backend, associados à sessão em memória. Nunca são enviados ao navegador em cookies, HTML, JSON ou logs.
- **Configuração do cookie:** `HttpOnly; SameSite=Lax; Path=/` (e `Secure` quando `COOKIE_SECURE=true`, obrigatório atrás de HTTPS em produção).
- **Persistência:** Estruturas em memória com expiração (`expires_at`) e limpeza periódica. **Não sobrevivem a reinicialização do processo** — limitação deliberada e documentada para manter a demonstração minimalista.

### AD-04 — Tentativas OAuth isoladas por `state` e `attempt_cookie`

- Ao iniciar `/auth/login`, o backend cria uma tentativa em memória contendo `state`, `nonce`, `code_verifier`, `created_at` e `expires_at`, e vincula essa tentativa ao navegador por meio de um cookie `HttpOnly; SameSite=Lax` temporário (`roblox_oauth_attempt`).
- No `/callback`, o servidor exige **simultaneamente**:
  1. Que o cookie da tentativa exista e corresponda a uma tentativa válida e não expirada.
  2. Que o `state` da query coincida com o `state` da tentativa (comparação em tempo constante via `timingSafeEql`).
- A tentativa é **consumida (removida) imediatamente** ao entrar no callback, impedindo reuso de `state` ou de código.

### AD-05 — Fluxo Authorization Code + PKCE (`S256`) + `client_secret`

- Mesmo sendo um cliente confidencial (com `client_secret` mantido apenas no backend), esta demonstração também envia `code_challenge` / `code_verifier` (`S256`) e `nonce`, seguindo as melhores práticas atuais de OAuth 2.0 / OIDC.
- Na troca em `POST https://apis.roblox.com/oauth/v1/token`, envia `client_id` e `client_secret` via `application/x-www-form-urlencoded` (`client_secret_post`, explicitamente suportado em `token_endpoint_auth_methods_supported`).

### AD-06 — Logging com redação de credenciais

- O módulo `src/logger.luau` centraliza os logs da aplicação e mascara automaticamente chaves sensíveis (`client_secret`, `access_token`, `refresh_token`, `id_token`, `code`, `code_verifier`, `authorization`, `cookie`).

## 4. Mapeamento de Módulos

```
src/
├── main.luau          Bootstrap, limpeza periódica e inicialização do servidor
├── config.luau        Carregamento de .env / env vars e validação de configuração
├── errors.luau        Erros estruturados da aplicação e tradução para mensagens seguras
├── encoding.luau      Base64 URL-safe, hex, form-urlencoded e parser de query string
├── crypto_util.luau   CSPRNG, SHA-256, timing-safe equal e utilitários binários
├── logger.luau        Logger estruturado com redação de segredos
├── pkce.luau          Geração de code_verifier, code_challenge (S256), state e nonce
├── es256.luau         Verificador ECDSA P-256 (ES256) para JWK -> assinatura JWT
├── oidc.luau          Download/cache de JWKS e validação completa de ID Token (OIDC)
├── tokens.luau        Modelo de ciclo de vida, expiração e rotação de refresh tokens
├── oauth.luau         Authorize URL, troca de authorization code, refresh e revogação
├── userinfo.luau      Consulta a GET /oauth/v1/userinfo e normalização do perfil
├── sessions.luau      Tentativas OAuth temporárias e sessões locais em memória
├── http_util.luau     Cookies, headers de segurança, respostas JSON/HTML/redirect
├── http_server.luau   Servidor HTTP/1.1 nativo (zune.net) com URI_LIMIT = 8192
└── router.luau        Roteamento HTTP (/auth/*, /callback, /api/* e estáticos)
```

## 5. Limitações Conhecidas

1. **Armazenamento em memória:** Reiniciar o servidor encerra todas as sessões e tentativas pendentes. Em produção, utilize Redis ou banco de dados.
2. **Ambiente local HTTP:** Em `http://localhost`, cookies não usam `Secure` por padrão (`COOKIE_SECURE=false`). Em produção, HTTPS é obrigatório.
3. **Renovação sob demanda:** Não há worker de renovação em segundo plano; a demonstração renova via botão/rota `POST /api/token/refresh` (ou antes de consultar `userinfo`, quando necessário).
4. **Verificador `ES256` em Luau puro:** Correto para a demonstração e validado contra OpenSSL 3.5, porém mais lento que uma implementação nativa em C/Zig/Rust.
5. **Single-threaded cooperative I/O:** Adequado para demonstração local; não dimensionado para tráfego de produção.
