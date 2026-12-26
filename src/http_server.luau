--!strict
-- Servidor HTTP/1.1 minimalista construido sobre zune.net.openSocket e
-- zune.net.http.parseRequestHead.
--
-- Motivo (ADR AD-02): no Zune 0.6.2, @zune/net/http/server define URI_LIMIT = 256
-- de forma fixa e nao configuravel. URLs de callback do Roblox com `code` e `state`
-- frequentemente excedem 256 bytes, resultando em 414 URI Too Large.
-- Este wrapper mantem zero dependencias externas e eleva o limite para 8192 bytes.

local net = zune.net
local task = zune.task

local http_util = require("./http_util")

export type HttpRequest = {
    method: string,
    target: string,
    path: string,
    query: string?,
    headers: { [string]: string },
    body: string,
}

export type ServerOptions = {
    host: string,
    port: number,
    max_uri_size: number?,
    max_headers: number?,
    max_header_size: number?,
    max_body_size: number?,
    handler: (req: HttpRequest) -> http_util.HttpResponse,
}

local DEFAULT_MAX_URI = 8192
local DEFAULT_MAX_HEADERS = 100
local DEFAULT_MAX_HEADER_SIZE = 8192
local DEFAULT_MAX_BODY_SIZE = 65536
local RECV_CHUNK = 8192

local http_server = {}

local function sendAll(sock: Socket, data: string): boolean
    local total = #data
    local sent = 0
    while sent < total do
        if not sock.open then
            return false
        end
        local n, err = sock:send(data, sent, total - sent)
        if err then
            return false
        end
        if n == 0 then
            task.wait()
        else
            sent += n
        end
    end
    return true
end

local function serializeResponse(res: http_util.HttpResponse): string
    local reason = res.reason or "OK"
    local lines: { string } = { `HTTP/1.1 {res.status} {reason}` }
    local hasContentLength = false
    local hasConnection = false
    for k, v in res.headers do
        local lower = string.lower(k)
        if lower == "content-length" then
            hasContentLength = true
        elseif lower == "connection" then
            hasConnection = true
        end
        table.insert(lines, `{k}: {v}`)
    end
    if res.set_cookies then
        for _, cookieLine in res.set_cookies do
            table.insert(lines, `Set-Cookie: {cookieLine}`)
        end
    end
    if not hasContentLength then
        table.insert(lines, `Content-Length: {#res.body}`)
    end
    if not hasConnection then
        table.insert(lines, "Connection: close")
    end
    table.insert(lines, "")
    table.insert(lines, res.body)
    return table.concat(lines, "\r\n")
end

local function sendErrorResponse(sock: Socket, status: number, reason: string, message: string)
    local res = http_util.text(status, message, "text/plain; charset=utf-8")
    res.reason = reason
    sendAll(sock, serializeResponse(res))
end

local function handleClient(sock: Socket, opts: ServerOptions)
    local maxUri = opts.max_uri_size or DEFAULT_MAX_URI
    local maxHeaders = opts.max_headers or DEFAULT_MAX_HEADERS
    local maxHeaderSize = opts.max_header_size or DEFAULT_MAX_HEADER_SIZE
    local maxBodySize = opts.max_body_size or DEFAULT_MAX_BODY_SIZE

    local ok, err = pcall(function()
        local rawParts: { string } = {}
        local totalLen = 0
        local scratch = buffer.create(RECV_CHUNK)
        local maxHeadBytes = maxUri + maxHeaderSize + 1024

        local nextPos: number? = nil
        local method: string? = nil
        local target: string? = nil
        local headers: { [string]: string }? = nil
        local contentLen = 0

        -- 1. Ler ate concluir o cabecalho HTTP
        while true do
            local n, recvErr = sock:recv(scratch, 0, RECV_CHUNK)
            if recvErr or n == 0 then
                return
            end
            table.insert(rawParts, buffer.readstring(scratch, 0, n))
            totalLen += n
            local joined = if #rawParts == 1 then rawParts[1] else table.concat(rawParts)

            local pos, mOrErr, uri, _encoded, _ka, hdrs, cLen, chunked =
                net.http.parseRequestHead(joined, 0, #joined, maxUri, maxHeaders, maxHeaderSize)

            if pos and mOrErr and uri and hdrs then
                if chunked then
                    sendErrorResponse(sock, 400, "Bad Request", "Transfer-Encoding chunked nao suportado.")
                    return
                end
                nextPos = pos
                method = mOrErr
                target = uri
                headers = hdrs
                contentLen = cLen or 0
                rawParts = { joined }
                break
            elseif mOrErr then
                if mOrErr == "URI too large" then
                    sendErrorResponse(sock, 414, "URI Too Large", "URI excede o limite configurado.")
                elseif mOrErr == "too many headers" or mOrErr == "header too large" then
                    sendErrorResponse(sock, 431, "Request Header Fields Too Large", "Cabecalhos excedem o limite.")
                else
                    sendErrorResponse(sock, 400, "Bad Request", "Requisicao HTTP malformada.")
                end
                return
            elseif totalLen > maxHeadBytes then
                sendErrorResponse(sock, 431, "Request Header Fields Too Large", "Cabecalho excede o limite.")
                return
            end
        end

        if contentLen > maxBodySize then
            sendErrorResponse(sock, 413, "Content Too Large", "Corpo da requisicao excede o limite.")
            return
        end

        -- 2. Ler corpo completo se Content-Length > 0
        local joined = rawParts[1]
        local bodyStart = (nextPos :: number) + 1 -- Luau string.sub eh 1-indexed
        local body = string.sub(joined, bodyStart)

        while #body < contentLen do
            local remaining = contentLen - #body
            local toRead = math.min(RECV_CHUNK, remaining)
            local n, recvErr = sock:recv(scratch, 0, toRead)
            if recvErr or n == 0 then
                return
            end
            body ..= buffer.readstring(scratch, 0, n)
        end
        if #body > contentLen then
            body = string.sub(body, 1, contentLen)
        end

        local path, query = http_util.splitTarget(target :: string)
        local req: HttpRequest = {
            method = method :: string,
            target = target :: string,
            path = path,
            query = query,
            headers = headers :: { [string]: string },
            body = body,
        }

        local callOk, response = pcall(opts.handler, req)
        if not callOk then
            sendErrorResponse(sock, 500, "Internal Server Error", "Erro interno do servidor.")
            return
        end
        sendAll(sock, serializeResponse(response))
    end)

    if not ok and err then
        -- Nunca envia stack trace para o cliente
        if sock.open then
            pcall(sendErrorResponse, sock, 500, "Internal Server Error", "Erro interno do servidor.")
        end
    end
    if sock.open then
        pcall(sock.close, sock)
    end
end

function http_server.serve(opts: ServerOptions): () -> ()
    local socket = net.openSocket("ipv4", "stream", "tcp")
    socket:setReuseAddress(true)
    socket:bindAddress(opts.host, opts.port)
    socket:listen(128)

    local stopped = false
    task.spawn(function()
        while not stopped do
            local ok, client = pcall(function()
                return socket:accept()
            end)
            if not ok then
                if stopped then
                    break
                end
                task.wait(0.01)
                continue
            end
            task.spawn(handleClient, client, opts)
        end
    end)

    return function()
        stopped = true
        if socket.open then
            pcall(socket.close, socket)
        end
    end
end

return http_server
