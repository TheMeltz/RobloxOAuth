# Roblox OAuth 2.0 / OpenID Connect

[![Get it on GitHub](https://raw.githubusercontent.com/rubenpgrady/get-it-on-github/refs/heads/main/get-it-on-github.png)](https://github.com/TheMeltz/RobloxOAuth)

Demonstração mínima, funcional e segura de autenticação **OAuth 2.0 + OpenID Connect (OIDC)** com o Roblox — sem frameworks de frontend, sem banco de dados e sem hospedagem externa.

Este repositório traz **duas versões do backend** que compartilham a mesma interface em `public/`:

- **TypeScript + Node.js 22+ (`node-ts/`):** versão enxuta (apenas 4 arquivos e zero dependências de runtime). Veja [node-ts/README.md](node-ts/README.md).
- **Luau + Zune (raiz):** implementação de referência completa em Luau fora do Roblox Studio. Documentação técnica abaixo e em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 1. Propósito da demonstração

Permitir que um desenvolvedor veja e execute localmente o fluxo completo **Authorization Code + PKCE (`S256`)** com validação criptográfica do **`id_token` (`ES256`)**, consulta ao **`userinfo`**, **sessão local opaca**, **renovação com rotação de refresh token** e **revogação/logout**.

A aplicação **não** é uma plataforma de contas nem possui banco de dados de usuários: o foco é ensinar o protocolo com clareza e sem atalhos de segurança.

## 2. O que é OAuth 2.0 e OpenID Connect no Roblox

- **OAuth 2.0** é o protocolo de **autorização delegada**: o usuário concede permissão a uma aplicação externa para agir dentro de escopos específicos, sem nunca entregar sua senha do Roblox.
- **OpenID Connect (OIDC)** é a camada de **identidade** sobre o OAuth 2.0. Ao solicitar o escopo `openid`, o Roblox emite um **`id_token`** (JWT assinado com **`ES256`**) que prova a identidade autenticada por meio do identificador estável **`sub`** (ID do usuário Roblox).

### Escopos de identidade vs. escopos de recursos

Esta demonstração solicita apenas o mínimo necessário:

- `openid`: ativa o OpenID Connect (`id_token` e claim `sub`).
- `profile`: permite obter username, display name e URL do avatar em `GET /oauth/v1/userinfo`.
- `user.social:read` *(opcional)*: demonstra a leitura de redes sociais vinculadas (`socialNetworkProfiles`) em `GET /cloud/v2/users/{userId}`.

Escopos adicionais (como Data Stores, Messaging Service, Assets ou Groups) são **permissões de acesso a recursos Open Cloud** e não são necessários apenas para autenticar o usuário.

### OAuth 2.0 vs. API Key

| Critério | OAuth 2.0 | API Key (Open Cloud) |
| --- | --- | --- |
| **Quem autoriza** | Cada usuário individualmente, na tela de consentimento do Roblox. | O próprio criador/organização, no Creator Dashboard. |
| **Caso de uso** | Aplicações web/ferramentas usadas por terceiros ("Entrar com Roblox"). | Automação própria, CI/CD e scripts backend sem login de usuário final. |
| **Escopo** | Delegado por usuário e revogável pelo próprio usuário. | Fixo na chave, vinculado ao criador/experiência. |

*(Mecanismos de API key não são implementados nesta demonstração.)*

## 3. Por que Luau + Zune

- **Luau nativo fora do Studio:** o projeto mostra que a linguagem usada no Roblox também pode construir backends web reais.
- **Zune (`0.6.2`, Luau `0.751`):** runtime único em Zig com `zune.crypto` (SHA-256, CSPRNG, `timingSafeEql`, TLS), `zune.serde` (JSON, Base64), `zune.net` (TCP/HTTP), cliente HTTPS nativo (`@zune/net/http/client`) e executor de testes (`@zune/testing`).
- **Zero dependências de outras linguagens:** não há Node.js, Bun, Python, Express ou frameworks frontend.

## 4. Pré-requisitos

1. **Zune** `0.6.2` ou superior instalado e disponível no `PATH` (`zune --version`).
2. **Conta Roblox** apta a criar e testar aplicações OAuth 2.0 no Creator Dashboard (contas 13+, sendo que a publicação pública exige verificação de identidade).
3. Navegador web moderno e acesso à internet para os endpoints oficiais `https://apis.roblox.com/oauth/*`.

> **Atenção ao `.config.luau`:** o alias `@zune` aponta para a pasta `lib/std` do seu Zune instalado (exibida em `zune info`). Se o seu Zune estiver em um caminho diferente de `/home/www/.zune/runtime/lib/std`, atualize o arquivo [.config.luau](.config.luau).

## 5. Como registrar a aplicação no Roblox

1. Acesse o [Creator Dashboard](https://create.roblox.com/dashboard/credentials?activeTab=OAuthTab) e vá em **Open Cloud → OAuth 2.0 Apps**.
2. Clique em **Create OAuth2 App**.
3. Preencha nome, descrição e demais campos obrigatórios.
4. Em **Redirect URIs**, cadastre **exatamente**:
   ```text
   http://localhost:3000/callback
   ```
   *(O Roblox exige correspondência exata de esquema, host, porta e caminho.)*
5. Em **Selected Scopes**, adicione apenas:
   - `openid`
   - `profile`
   - `user.social:read` *(opcional, para o botão de redes sociais)*
6. Salve a aplicação e copie:
   - **Client ID** (`ROBLOX_CLIENT_ID`)
   - **Client Secret** (`ROBLOX_CLIENT_SECRET`) — exibido apenas na criação/rotação; guarde com segurança.
7. Se você for testar com outras contas além da sua, publique/autorize o aplicativo conforme as regras atuais do modo beta do OAuth 2.0 no Creator Dashboard.

## 6. Como configurar as credenciais

Copie o arquivo de exemplo para `.env`:

```bash
cp .env.example .env
```

Edite `.env` com os valores reais do Creator Dashboard:

```env
ROBLOX_CLIENT_ID=seu_client_id_real
ROBLOX_CLIENT_SECRET=seu_client_secret_real
ROBLOX_REDIRECT_URI=http://localhost:3000/callback
PORT=3000
HOST=127.0.0.1
ROBLOX_SCOPES=openid profile user.social:read
COOKIE_SECURE=false
```

> **Segurança:** o arquivo `.env` está no `.gitignore` e **nunca** deve ser commitado. O `ROBLOX_CLIENT_SECRET` permanece exclusivamente no backend em Luau e jamais é enviado ao navegador.

## 7. Como executar o servidor local

```bash
zune run src/main.luau
```

Ou com recarregamento automático durante desenvolvimento:

```bash
zune watch src/main.luau
```

Em seguida, abra no navegador:

```text
http://localhost:3000
```

*(Use o mesmo host configurado em `ROBLOX_REDIRECT_URI`: se cadastrou `http://localhost:3000/callback`, acesse `http://localhost:3000` para que o cookie `roblox_oauth_attempt` seja enviado corretamente no retorno.)*

## 8. Como realizar o primeiro login

1. Na página inicial, clique em **Entrar com Roblox**.
2. No site oficial do Roblox, entre na sua conta (se ainda não estiver conectado) e revise as permissões `openid` e `profile`.
3. Clique em **Confirm and Give Access** (ou equivalente).
4. O Roblox redirecionará seu navegador de volta para `/callback`.
5. O backend validará a tentativa, o `state`, trocará o código usando PKCE + `client_secret`, validará a assinatura `ES256` e as claims do `id_token`, consultará `/userinfo` e criará sua sessão local.
6. A interface exibirá seu **avatar**, **display name**, **username**, **ID Roblox (`sub`)** e o selo de identidade validada.
7. Recarregue a página (`F5`): a sessão local deve continuar ativa.

## 9. Como funciona cada etapa do fluxo

```mermaid
sequenceDiagram
    actor U as Usuário
    participant B as Navegador
    participant A as Aplicação Luau (Zune)
    participant R as Servidor Roblox (Consentimento)
    participant O as Endpoints OAuth/OIDC

    U->>B: Clica em "Entrar com Roblox"
    B->>A: GET /auth/login
    Note over A: Gera state, nonce, code_verifier<br/>e code_challenge (S256)<br/>Salva tentativa em memória
    A-->>B: 302 Redirect + cookie HttpOnly (tentativa)
    B->>R: GET /oauth/v1/authorize?...&code_challenge=...
    U->>R: Faz login e aprova escopos (openid profile)
    R-->>B: 302 Redirect para /callback?code=...&state=...
    B->>A: GET /callback?code=...&state=... + cookie tentativa
    Note over A: Consome tentativa (uso único)<br/>Valida state em tempo constante
    A->>O: POST /oauth/v1/token (code, code_verifier, client_secret)
    O-->>A: access_token, refresh_token, id_token
    A->>O: GET /oauth/v1/certs (JWKS, com cache)
    O-->>A: Chave pública EC P-256 (ES256)
    Note over A: Valida assinatura ES256,<br/>iss, aud, exp, nbf, iat, sub e nonce
    A->>O: GET /oauth/v1/userinfo (Bearer access_token)
    O-->>A: sub, preferred_username, nickname, picture
    Note over A: Cria sessão local opaca em memória<br/>(tokens NÃO vão para o navegador)
    A-->>B: 302 / + cookie de sessão (HttpOnly, SameSite=Lax)
    B->>A: GET /api/session
    A-->>B: Perfil validado e metadados seguros (sem tokens)
```

### Sessão local vs. autorização OAuth

- A **sessão local** é controlada por um cookie opaco (`roblox_demo_session`) com 256 bits aleatórios, `HttpOnly` e `SameSite=Lax`. Ela identifica o usuário apenas dentro desta aplicação.
- A **autorização OAuth** (e seus `access_token` / `refresh_token`) fica **exclusivamente no backend** e representa a permissão concedida pelo usuário no Roblox.

## 10. Como testar logout, renovação e suíte automatizada

### Testes automatizados (sem credenciais reais)

```bash
zune test tests/run_tests.luau
```

A suíte executa **27 testes** cobrindo:
- Base64 URL-safe e parser de query string;
- Cálculo PKCE `S256` comparado ao vetor oficial da **RFC 7636 Anexo B**;
- Geração criptográfica e comparação em tempo constante (`timingSafeEql`);
- Carregamento de `.env` e redação de segredos no logger;
- Validação `ES256` e claims OIDC (`iss`, `aud`, `exp`, `nonce`, `alg: none`, payload adulterado) contra assinaturas reais geradas pelo **OpenSSL 3.5**;
- Uso único de `state`/tentativa, expiração e isolamento entre sessões;
- Rotação de refresh token e tratamento de erros HTTP/rede;
- Rotas `/auth/login`, `/callback`, `/api/session`, `/api/token/refresh` e `/auth/logout`.

### Roteiro de teste manual (com aplicação registrada)

1. **Login completo:** clique em **Entrar com Roblox**, autorize e confira avatar, username, display name e `sub`.
2. **Persistência de sessão:** pressione `F5` e confirme que continua autenticado.
3. **Renovação de token:** clique em **Renovar token** e confirme que o backend renova via `POST /oauth/v1/token` (e informa se o refresh token foi rotacionado).
4. **Atualização de perfil:** clique em **Atualizar perfil** para disparar nova consulta a `GET /oauth/v1/userinfo`.
5. **Autorização negada:** saia, clique em **Entrar com Roblox** e cancele no Roblox; confira a mensagem amigável na interface.
6. **Proteção de `state`:** acesse manualmente `http://localhost:3000/callback?code=falso&state=invalido` e confirme a rejeição.
7. **Logout local:** clique em **Sair desta aplicação** e confirme que a sessão local é encerrada.
8. **Logout com revogação:** entre novamente e clique em **Sair e revogar no Roblox**; confirme que a sessão local é encerrada e a revogação é solicitada a `POST /oauth/v1/token/revoke`.

## 11. Estrutura do repositório

```text
RobloxOAuth/
├── .config.luau              # Alias @zune -> std do runtime local
├── .env.example              # Exemplo de configuração (sem segredos reais)
├── .gitignore
├── zune.toml                 # Scripts do workspace (start, dev, test)
├── README.md                 # Documentação de uso em PT-BR
├── docs/
│   └── ARCHITECTURE.md       # Diagnóstico Zune/Roblox, ADRs e limitações
├── public/
│   ├── index.html            # Interface demonstrativa (2 estados + erros)
│   ├── styles.css            # CSS convencional responsivo
│   └── app.js                # JavaScript vanilla (fetch same-origin)
├── src/
│   ├── main.luau             # Bootstrap do servidor e limpeza periódica
│   ├── config.luau           # Leitura de .env e variáveis de ambiente
│   ├── errors.luau           # Erros estruturados e mensagens seguras
│   ├── encoding.luau         # Base64 URL-safe, hex, form-urlencoded
│   ├── crypto_util.luau      # CSPRNG, SHA-256, timingSafeEqual
│   ├── logger.luau           # Logs estruturados com redação de segredos
│   ├── pkce.luau             # PKCE (S256), state e nonce
│   ├── es256.luau            # Verificador ECDSA P-256 (ES256)
│   ├── oidc.luau             # Cache JWKS + validação do ID Token
│   ├── tokens.luau           # Ciclo de vida e rotação de refresh tokens
│   ├── oauth.luau            # authorize, token, refresh e revoke
│   ├── userinfo.luau         # Consulta a /oauth/v1/userinfo
│   ├── sessions.luau         # Tentativas OAuth e sessões em memória
│   ├── http_util.luau        # Cookies, headers de segurança e JSON
│   ├── http_server.luau      # Servidor HTTP/1.1 nativo (URI_LIMIT = 8192)
│   └── router.luau           # Rotas HTTP e arquivos estáticos
└── tests/
    └── run_tests.luau        # 27 testes automatizados com @zune/testing
```

## 12. Limitações conhecidas e considerações para produção

### Limitações desta demonstração

- **Armazenamento em memória:** reiniciar o processo apaga todas as sessões e tentativas OAuth pendentes.
- **HTTP local:** `COOKIE_SECURE=false` é aceito apenas para `http://localhost` em desenvolvimento.
- **Renovação sob demanda:** não há agendamento em segundo plano para renovar tokens automaticamente antes de vencerem.
- **Verificação `ES256` em Luau puro:** o Zune `0.6.2` não inclui `ECDSA P-256` nativo em `zune.crypto` (veja **AD-01** em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)). A implementação atual valida apenas dados públicos e foi conferida contra OpenSSL 3.5, mas é mais lenta (~1,2s por assinatura) do que código nativo.
- **Servidor HTTP próprio sobre `zune.net`:** criado para contornar o limite fixo `URI_LIMIT = 256` do `@zune/net/http/server` no Zune `0.6.2` (veja **AD-02**).

### O que adaptar para produção

1. **HTTPS obrigatório** e `COOKIE_SECURE=true` (com TLS terminado em proxy reverso ou nativamente).
2. **Persistência externa** (Redis ou banco de dados) para sessões, tentativas OAuth e tokens criptografados em repouso.
3. **Biblioteca criptográfica nativa** para verificação `ES256` assim que o runtime suportar (ou via serviço/biblioteca auditada).
4. **Rate limiting** nas rotas `/auth/login`, `/callback` e `/api/token/refresh`, além de monitoramento/alertas sem registro de tokens.
5. **Política de CORS/CSRF e headers** revisada para o domínio real da aplicação.
6. **Redirect URI de produção** cadastrado no Creator Dashboard em HTTPS.
