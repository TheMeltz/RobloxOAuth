# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Desenvolvedores Roblox PT-BR acompanhando o tutorial do **Desafio Mestre do Conhecimento 2026** no DevForum PT-BR. Eles executam o projeto localmente para entender e reproduzir o fluxo real de OAuth 2.0 / OpenID Connect do Roblox fora do Roblox Studio.

## Product Purpose

Demonstrar de forma real, segura e reproduzível a autenticação delegada **OAuth 2.0 + OpenID Connect** do Roblox em uma aplicação web local: o usuário clica em **Entrar com Roblox**, autoriza os escopos mínimos (`openid`, `profile`) e retorna com sua identidade validada, sessão local independente, renovação com rotação de refresh token e opção de logout local ou com revogação remota.

O projeto serve como implementação de referência para um tutorial técnico — não é um produto comercial nem uma plataforma de gerenciamento de contas.

## Positioning

Implementação educacional minimalista com **zero dependências de runtime**, mantendo segurança real do protocolo (Authorization Code + PKCE `S256`, `state`, `nonce`, validação criptográfica de ID token `ES256`, tokens restritos ao backend e cookie de sessão `HttpOnly; SameSite=Lax`) em duas versões paralelas que compartilham a mesma interface: **Luau + Zune** (raiz) e **TypeScript + Node.js** (`node-ts/`).

## Operating Context

- Execução exclusivamente local (`http://localhost:3000`), sem depender do Roblox Studio, hospedagem externa ou serviços pagos.
- Credenciais configuradas via `.env` (`ROBLOX_CLIENT_ID`, `ROBLOX_CLIENT_SECRET`, `ROBLOX_REDIRECT_URI`).
- Interface servida pelo próprio backend (`public/index.html`, `public/styles.css`, `public/app.js`).
- Acompanha documentação técnica em português (`README.md`, `docs/ARCHITECTURE.md`, `node-ts/README.md`) e suítes de testes automatizados.

## Capabilities and Constraints

- Idioma fixo: **apenas português brasileiro (PT-BR)**.
- Interface minimalista em HTML, CSS e JavaScript convencionais, sem frameworks frontend.
- Sem banco de dados, sem sistema de cadastro de contas, sem integração com Discord e sem uso de API keys.
- Armazenamento de tentativas OAuth e sessões em memória (não sobrevive a reinicialização do servidor).
- `client_secret`, `access_token`, `refresh_token` e `id_token` permanecem exclusivamente no backend; nunca vão para o navegador nem para logs.
- **Em aberto:** a prioridade final entre as duas versões do backend (Luau + Zune na raiz vs. TypeScript + Node.js em `node-ts/`) para o tutorial não foi definida pelo usuário; ambas coexistem no repositório.

## Evidence on Hand

- Versão Luau + Zune validada com 27 testes em `tests/run_tests.luau` (incluindo vetor RFC 7636 Anexo B e assinaturas `ES256` reais do OpenSSL 3.5), smoke test HTTP e consulta real ao JWKS oficial do Roblox.
- Versão TypeScript + Node.js validada com 5 testes em `node-ts/tests/oauth.test.ts` e smoke test HTTP.
- Interface existente em `public/` (ainda sem `DESIGN.md` documentado).
- Não há login real executado com credenciais do Creator Dashboard neste ambiente.

## Product Principles

1. **Correção de segurança antes de conveniência:** nunca simplificar PKCE, `state`, `nonce`, validação `ES256` ou proteção de tokens.
2. **Minimalismo didático:** manter poucos componentes e responsabilidades claras para facilitar o aprendizado no tutorial.
3. **Independência e reprodutibilidade:** rodar localmente sem Roblox Studio, serviços pagos ou dependências pesadas.
4. **Transparência sobre limites:** deixar explícito o que é exclusivo de demonstração local (armazenamento em memória, HTTP sem `Secure`, renovação sob demanda).

## Accessibility & Inclusion

- Conteúdo em PT-BR claro e direto, com mensagens compreensíveis para erros e cancelamentos do fluxo OAuth.
- Contraste legível, estados visuais claros (carregando, não autenticado, autenticado, erro) e fallback acessível quando a imagem de perfil está ausente ou falha.
