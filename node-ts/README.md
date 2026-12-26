# Versão enxuta — Roblox OAuth 2.0 com TypeScript + Node.js

Segunda versão do backend, pensada para ser **mais curta e direta em tutoriais**. Utiliza apenas APIs nativas do **Node.js 22+** (`node:http`, `node:crypto`, `fetch`, `node:test`) — **zero dependências de runtime** — e reutiliza a mesma interface em `../public`.

> Para a versão original em **Luau + Zune**, veja o [README principal](../README.md).

## Estrutura (apenas 4 arquivos de código)

```text
node-ts/
├── package.json         # Scripts start, dev e test (sem runtime deps)
├── tsconfig.json        # Configuração TypeScript estrita
├── .env.example         # Exemplo de variáveis de ambiente
├── src/
│   ├── config.ts        # Lê .env (local ou da raiz) e valida credenciais
│   ├── security.ts      # PKCE S256, state, nonce, JWKS e ES256 nativo
│   ├── roblox.ts        # authorize, exchange, refresh, revoke e userinfo
│   └── server.ts        # HTTP, sessões em memória, cookies e rotas
└── tests/
    └── oauth.test.ts    # Testes com node:test
```

## Por que fica bem mais curto que a versão Luau?

O `node:crypto` do Node.js já possui verificação nativa de **ECDSA P-256 (`ES256`)** via `createPublicKey({ key: jwk, format: "jwk" })` + `verify("sha256", ..., { dsaEncoding: "ieee-p1363" })`, além de `node:http` (sem limite fixo de 256 bytes na URI) e `fetch` nativo.

## Como executar

Requisito: **Node.js 22.6+** (não precisa rodar `npm install`).

```bash
cd node-ts
# Opcional: se já existir ../.env na raiz, ele é reutilizado automaticamente.
# Caso contrário: cp .env.example .env

npm start
```

Acesse `http://localhost:3000`.

## Como rodar os testes

```bash
cd node-ts
npm test
```
