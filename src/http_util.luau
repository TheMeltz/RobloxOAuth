--!strict
-- Helpers HTTP: cookies, headers de seguranca, respostas JSON/HTML/redirect.

local json = zune.serde.json

export type HttpResponse = {
    status: number,
    reason: string?,
    headers: { [string]: string },
    set_cookies: { string }?,
    body: string,
}

export type CookieOptions = {
    http_only: boolean?,
    secure: boolean?,
    same_site: ("Lax" | "Strict" | "None")?,
    path: string?,
    max_age: number?,
}

local http_util = {}

local STATUS_REASONS: { [number]: string } = {
    [200] = "OK",
    [204] = "No Content",
    [302] = "Found",
    [303] = "See Other",
    [400] = "Bad Request",
    [401] = "Unauthorized",
    [403] = "Forbidden",
    [404] = "Not Found",
    [405] = "Method Not Allowed",
    [413] = "Content Too Large",
    [414] = "URI Too Large",
    [431] = "Request Header Fields Too Large",
    [500] = "Internal Server Error",
    [502] = "Bad Gateway",
}

function http_util.defaultSecurityHeaders(): { [string]: string }
    return {
        ["X-Content-Type-Options"] = "nosniff",
        ["X-Frame-Options"] = "DENY",
        ["Referrer-Policy"] = "no-referrer",
        ["Cross-Origin-Opener-Policy"] = "same-origin",
        ["Content-Security-Policy"] = "default-src 'self'; img-src 'self' https://*.rbxcdn.com https://*.roblox.com data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://apis.roblox.com",
    }
end

function http_util.mergeHeaders(base: { [string]: string }, extra: { [string]: string }?): { [string]: string }
    local out: { [string]: string } = {}
    for k, v in base do
        out[k] = v
    end
    if extra then
        for k, v in extra do
            out[k] = v
        end
    end
    return out
end

function http_util.json(
    status: number,
    payload: any,
    extraHeaders: { [string]: string }?,
    setCookies: { string }?
): HttpResponse
    local headers = http_util.mergeHeaders(http_util.defaultSecurityHeaders(), {
        ["Content-Type"] = "application/json; charset=utf-8",
        ["Cache-Control"] = "no-store",
    })
    if extraHeaders then
        headers = http_util.mergeHeaders(headers, extraHeaders)
    end
    return {
        status = status,
        reason = STATUS_REASONS[status] or "OK",
        headers = headers,
        set_cookies = setCookies,
        body = json.encode(payload),
    }
end

function http_util.text(
    status: number,
    body: string,
    contentType: string?,
    extraHeaders: { [string]: string }?
): HttpResponse
    local headers = http_util.mergeHeaders(http_util.defaultSecurityHeaders(), {
        ["Content-Type"] = contentType or "text/plain; charset=utf-8",
    })
    if extraHeaders then
        headers = http_util.mergeHeaders(headers, extraHeaders)
    end
    return {
        status = status,
        reason = STATUS_REASONS[status] or "OK",
        headers = headers,
        body = body,
    }
end

function http_util.redirect(location: string, setCookies: { string }?, status: number?): HttpResponse
    local code = status or 302
    local headers = http_util.mergeHeaders(http_util.defaultSecurityHeaders(), {
        ["Location"] = location,
        ["Cache-Control"] = "no-store",
    })
    return {
        status = code,
        reason = STATUS_REASONS[code] or "Found",
        headers = headers,
        set_cookies = setCookies,
        body = "",
    }
end

function http_util.parseCookies(cookieHeader: string?): { [string]: string }
    local cookies: { [string]: string } = {}
    if not cookieHeader or #cookieHeader == 0 then
        return cookies
    end
    for pair in string.gmatch(cookieHeader, "[^;]+") do
        local trimmed = string.gsub(pair, "^%s*(.-)%s*$", "%1")
        local eq = string.find(trimmed, "=", 1, true)
        if eq then
            local name = string.sub(trimmed, 1, eq - 1)
            local value = string.sub(trimmed, eq + 1)
            if #name > 0 then
                cookies[name] = value
            end
        end
    end
    return cookies
end

function http_util.formatSetCookie(name: string, value: string, opts: CookieOptions?): string
    local parts: { string } = { `{name}={value}` }
    local path = if opts and opts.path then opts.path else "/"
    table.insert(parts, `Path={path}`)
    if opts and opts.max_age ~= nil then
        table.insert(parts, `Max-Age={math.floor(opts.max_age)}`)
    end
    local sameSite = if opts and opts.same_site then opts.same_site else "Lax"
    table.insert(parts, `SameSite={sameSite}`)
    if not opts or opts.http_only ~= false then
        table.insert(parts, "HttpOnly")
    end
    if opts and opts.secure then
        table.insert(parts, "Secure")
    end
    return table.concat(parts, "; ")
end

function http_util.clearCookie(name: string, secure: boolean?): string
    return http_util.formatSetCookie(name, "", {
        http_only = true,
        secure = secure == true,
        same_site = "Lax",
        path = "/",
        max_age = 0,
    })
end

function http_util.splitTarget(target: string): (string, string?)
    local q = string.find(target, "?", 1, true)
    if not q then
        return target, nil
    end
    return string.sub(target, 1, q - 1), string.sub(target, q + 1)
end

-- Le um cabecalho de forma case-insensitive.
function http_util.getHeader(headers: { [string]: string }, targetName: string): string?
    local lower = string.lower(targetName)
    for k, v in headers do
        if string.lower(k) == lower then
            return v
        end
    end
    return nil
end

return http_util
