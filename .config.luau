-- Alias local para a biblioteca padrao do Zune instalado nesta maquina.
-- Caso o Zune esteja instalado em outro caminho, ajuste abaixo (use `zune info` para ver o diretorio library).
return {
    luau = {
        aliases = {
            zune = "/home/www/.zune/runtime/lib/std",
        },
    },
}
