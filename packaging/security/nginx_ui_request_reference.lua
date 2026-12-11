-- One server-generated reference per HTTP request; never trust request headers.
local M = {}
local MAX_HTML = 65536
local function reference()
    local value = ngx.var.request_id
    if type(value) == "string" and #value == 32 and value:match("^[a-f0-9]+$") then return value end
end
-- Only replace the canonical server-generated page, never arbitrary application
-- HTML. A failed proxy connection has upstream_status=502 too, so that variable
-- cannot tell whether Nginx generated the response body.
local function default_error_page(html, status)
    -- Nginx appends precisely six of these comments for Chrome/MSIE clients.
    -- Accept only that exact suffix; arbitrary trailing application content
    -- still disqualifies the response from replacement.
    for _, newline in ipairs({"\r\n", "\n"}) do
        local padding = string.rep("<!-- a padding to disable MSIE and Chrome friendly error page -->" .. newline, 6)
        if html:sub(-#padding) == padding then
            html = html:sub(1, -#padding - 1)
            break
        end
    end
    local title, heading, version = html:match("^%s*<html>\r?\n<head><title>([^<]+)</title></head>\r?\n<body>\r?\n<center><h1>([^<]+)</h1></center>\r?\n<hr><center>nginx([^<]*)</center>\r?\n</body>\r?\n</html>%s*$")
    if not title or title ~= heading or title:sub(1, 4) ~= tostring(status) .. " " then return false end
    return version == "" or version:match("^/[%d%.]+$") ~= nil
end
local function error_page(status, id)
    local messages = {
        [401] = {"Anmeldung erforderlich", "Bitte melden Sie sich an, um auf diese Seite zuzugreifen."},
        [403] = {"Zugriff nicht möglich", "Diese Anfrage wurde nicht zugelassen. Wenn Sie einen Fehler vermuten, wenden Sie sich bitte an den Support."},
        [500] = {"Etwas ist schiefgelaufen", "Die Anfrage konnte gerade nicht verarbeitet werden. Bitte versuchen Sie es später erneut."},
        [502] = {"Dienst vorübergehend nicht erreichbar", "Die Verbindung zum Dienst konnte gerade nicht hergestellt werden. Bitte versuchen Sie es in wenigen Augenblicken erneut."},
        [503] = {"Dienst vorübergehend nicht verfügbar", "Der Dienst kann derzeit keine Anfragen bearbeiten. Bitte versuchen Sie es später erneut."},
        [504] = {"Die Antwort dauert zu lange", "Der Dienst hat nicht rechtzeitig geantwortet. Bitte versuchen Sie es in wenigen Augenblicken erneut."},
    }
    local message = messages[status] or {"Dienst vorübergehend nicht verfügbar", "Die Anfrage konnte gerade nicht abgeschlossen werden. Bitte versuchen Sie es später erneut."}
    return [[<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>]] .. message[1] .. [[</title>
<style>
:root{color-scheme:light dark;font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#17233b;background:#eef2f8}*{box-sizing:border-box}body{margin:0;min-height:100vh;min-height:100svh;display:grid;place-items:center;padding:24px}main{width:100%;max-width:620px;background:#fff;border:1px solid #dce3ee;border-radius:20px;padding:clamp(24px,6vw,48px);box-shadow:0 12px 40px #17233b0b}.status{display:inline-block;margin:0 0 24px;padding:7px 12px;border-radius:8px;background:#edf2fc;color:#36558c;font-size:13px;font-weight:650;letter-spacing:.04em}h1{font-size:clamp(24px,4.5vw,32px);line-height:1.2;letter-spacing:-.025em;margin:0 0 16px}p{font-size:16px;line-height:1.65;color:#526078;margin:0}.reference{margin-top:32px;padding-top:24px;border-top:1px solid #e2e8f0}.reference>div>p{font-size:13px;font-weight:600}.reference code{margin-top:8px}.reference code{display:block;color:#243651;font-size:14px;overflow-wrap:anywhere;user-select:all;line-height:1.6}.hint{font-size:13px;margin-top:12px}@media(prefers-color-scheme:dark){:root{background:#101827;color:#eff4fc}main{background:#182338;border-color:#2b3c55}.status{background:#233652;color:#aecaff}p{color:#b4c1d5}.reference{border-color:#30415b}.reference code{color:#dae6fa}}
</style></head><body><main aria-labelledby="error-title"><p class="status">HTTP ]] .. tostring(status) .. [[</p><h1 id="error-title">]] .. message[1] .. [[</h1><p>]] .. message[2] .. [[</p><div class="reference"><div role="note" class="nginx-ui-request-reference"><p>Referenz-ID: <code>]] .. id .. [[</code></p></div><p class="hint">Bitte geben Sie diese ID bei einer Rückfrage an. Sie hilft uns, die Anfrage zu finden.</p></div></main></body></html>]]
end
function M.header()
    ngx.header["Server"] = nil
    local id = reference()
    if not id then return end
    ngx.header["X-Request-ID"] = id
    local status = ngx.status
    if status ~= 401 and status ~= 403 and (status < 500 or status > 599) then return end
    local content_type = ngx.header["Content-Type"]
    -- JSON/API and other non-HTML responses keep their original body and type.
    if content_type and content_type:lower():match("^%s*([^;%s]+)") ~= "text/html" then return end
    local encoded = ngx.header["Content-Encoding"]
    -- Do not corrupt or replace already encoded application responses.
    if encoded and encoded ~= "identity" then return end
    ngx.ctx.nginx_ui_request_reference = {id = id, chunks = {}, size = 0, status = status}
    ngx.header["Content-Length"] = nil
    ngx.header["ETag"] = nil
    ngx.header["Content-MD5"] = nil
    ngx.header["Last-Modified"] = nil
    ngx.header["Accept-Ranges"] = nil
    ngx.header["Cache-Control"] = "no-store"
    if not content_type then ngx.header["Content-Type"] = "text/html; charset=utf-8" end
end
function M.body()
    local state = ngx.ctx.nginx_ui_request_reference
    if not state then return end
    local chunk, eof = ngx.arg[1] or "", ngx.arg[2]
    state.size = state.size + #chunk
    if state.size > MAX_HTML then
        -- Preserve oversized application errors and stop buffering. The header
        -- remains authoritative even when we cannot safely annotate the body.
        ngx.arg[1] = table.concat(state.chunks) .. chunk
        ngx.ctx.nginx_ui_request_reference = nil
        return
    end
    state.chunks[#state.chunks + 1] = chunk
    if not eof then ngx.arg[1] = nil; return end
    chunk = table.concat(state.chunks)
    if default_error_page(chunk, state.status) then
        ngx.arg[1] = error_page(state.status, state.id)
        ngx.ctx.nginx_ui_request_reference = nil
        return
    end
    -- Keep an existing owned slot in place through chained proxies. Replacing
    -- the ID rather than moving its block preserves the visible card layout.
    local block = '<div role="note" class="nginx-ui-request-reference"><p>Referenz-ID: <code>' .. state.id .. '</code></p></div>'
    local replaced = false
    chunk = chunk:gsub('<div role="note" class="nginx%-ui%-request%-reference"><p>Referenz%-ID: <code>([a-f0-9]+)</code></p></div>', function(old_id)
        if #old_id == 32 then
            if replaced then return "" end
            replaced = true
            return block
        end
        return '<div role="note" class="nginx-ui-request-reference"><p>Referenz-ID: <code>' .. old_id .. '</code></p></div>'
    end)
    if replaced then
        ngx.arg[1] = chunk
        ngx.ctx.nginx_ui_request_reference = nil
        return
    end
    -- Owned block pages reserve an in-card slot, so the reference is visible
    -- without scrolling below a full-height upstream layout.
    local marker = "<!-- nginx-ui-request-reference -->"
    local slot = chunk:find(marker, 1, true)
    if slot then
        chunk = chunk:sub(1, slot - 1) .. block .. chunk:sub(slot + #marker)
        ngx.arg[1] = chunk
        ngx.ctx.nginx_ui_request_reference = nil
        return
    end
    local before, closing = chunk:match("^(.*)(</[bB][oO][dD][yY]%s*>.*)$")
    if before then
        chunk = before .. block .. closing
    elseif not chunk:find("<", 1, true) then
        -- Plain text served as HTML (e.g. an explicit return) has no open tags.
        chunk = chunk .. block
    end
    ngx.arg[1] = chunk
    ngx.ctx.nginx_ui_request_reference = nil
end
return M
