-- Automatic banning and the bot challenge page for NPM hosts.
-- Configured from NPM_AUTOBAN* / NPM_BOT_CHALLENGE* env vars by
-- /etc/s6-overlay/s6-rc.d/prepare/47-protection.sh, which writes npm_protect_conf.lua.
--
-- Autoban: an IP that gets too many error answers (404 scans, 403s, 429 rate limits, ...)
--   in a short window is refused for a while. Like fail2ban, but inside nginx.
-- Bot challenge: browsers solve a small proof-of-work in JavaScript once, then get a signed
--   cookie for a day. Scripts and bots that don't run JavaScript never reach the site.

-- The prepare script only installs hooks and a config when Lua protection is enabled.
local ok, conf = pcall(require, "npm_protect_conf")
if not ok then
	if not tostring(conf):find("module 'npm_protect_conf' not found", 1, true) then error(conf) end
	local function noop() end
	return { access = noop, log = noop }
end
local sha256 = require("resty.sha256")
local str = require("resty.string")

local dict = ngx.shared.npm_protect
local M = {}

local CHALLENGE_PATH = "/.npm-challenge/verify"
local COOKIE = "npm_pass"

local function b64url(s)
	return (ngx.encode_base64(s):gsub("%+", "-"):gsub("/", "_"):gsub("=", ""))
end

local function sign(data)
	return b64url(ngx.hmac_sha1(conf.secret, data))
end

local function sha256_hex(s)
	local h = sha256:new()
	h:update(s)
	return str.to_hex(h:final())
end

local function exempt()
	-- Trusted IPs (NPM_TRUSTED_IPS, localhost) and Let's Encrypt challenges are never touched
	return ngx.var.npm_trusted == "1" or ngx.var.npm_acme == "1"
end

local function host_matches(list)
	if list == true then
		return true
	end
	local host = string.lower(ngx.var.host or "")
	for _, h in ipairs(list) do
		if h == host then
			return true
		end
		-- "*.example.com" matches sub.example.com and example.com
		if h:sub(1, 2) == "*." then
			local base = h:sub(3)
			if host == base or host:sub(-(#base + 1)) == "." .. base then
				return true
			end
		end
	end
	return false
end

-- Cookie: "<expiry>.<signature of ip|expiry>"
local function valid_pass(cookie, ip)
	if not cookie then
		return false
	end
	local exp, sig = cookie:match("^(%d+)%.([%w_-]+)$")
	exp = tonumber(exp)
	if not exp or exp < ngx.time() then
		return false
	end
	return sig == sign(ip .. "|" .. exp)
end

local function safe_return_path(r)
	-- Only same-site paths, never "//evil.com" or "http://..."
	if type(r) ~= "string" or r:sub(1, 1) ~= "/" or r:sub(1, 2) == "//" or r:find("[\r\n\\]") then
		return "/"
	end
	return r
end

local function html_escape(s)
	return (s:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub('"', "&quot;"):gsub("'", "&#39;"))
end

local PAGE = [[<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Checking your browser…</title>
<style>body{font-family:system-ui,sans-serif;background:#111827;color:#e5e7eb;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}
.box{max-width:28rem;padding:2rem;text-align:center}.spin{width:2.5rem;height:2.5rem;border:4px solid #374151;border-top-color:#a78bfa;border-radius:50%;margin:0 auto 1.5rem;animation:s 1s linear infinite}
@keyframes s{to{transform:rotate(360deg)}}small{color:#9ca3af}</style></head>
<body><div class="box"><div class="spin"></div><h1>Checking your browser…</h1>
<p>This only takes a moment and happens once a day.</p><noscript><p><b>Please turn on JavaScript to continue.</b></p></noscript>
<small>Protected by Nginx Proxy Manager</small></div>
<script>
(async()=>{const c="%CHALLENGE%",d=%DIFFICULTY%,r="%RETURN%",z="0".repeat(d),e=new TextEncoder();
for(let n=0;;n++){const b=await crypto.subtle.digest("SHA-256",e.encode(c+n));
const h=[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");
if(h.startsWith(z)){location.replace("]] .. CHALLENGE_PATH .. [[?c="+encodeURIComponent(c)+"&n="+n+"&r="+encodeURIComponent(r));return;}}})();
</script></body></html>]]

local function serve_challenge(ip)
	local ts = ngx.time()
	local challenge = ts .. "." .. sign("challenge|" .. ip .. "|" .. ts)
	local body = PAGE:gsub("%%CHALLENGE%%", challenge)
		:gsub("%%DIFFICULTY%%", tostring(conf.challenge_difficulty))
		:gsub("%%RETURN%%", function()
			return html_escape(safe_return_path(ngx.var.request_uri))
		end)
	ngx.status = 503
	ngx.header["Content-Type"] = "text/html; charset=utf-8"
	ngx.header["Cache-Control"] = "no-store"
	ngx.header["Retry-After"] = "5"
	ngx.print(body)
	return ngx.exit(503)
end

local function verify_challenge(ip)
	local args = ngx.req.get_uri_args(10)
	local c, n = args.c, args.n
	local r = safe_return_path(args.r)
	if type(c) ~= "string" or type(n) ~= "string" or not n:match("^%d+$") or #n > 12 then
		return serve_challenge(ip)
	end
	local ts, sig = c:match("^(%d+)%.([%w_-]+)$")
	ts = tonumber(ts)
	-- The challenge must be ours, for this IP, and less than 5 minutes old
	if not ts or ngx.time() - ts > 300 or sig ~= sign("challenge|" .. ip .. "|" .. ts) then
		return serve_challenge(ip)
	end
	if sha256_hex(c .. n):sub(1, conf.challenge_difficulty) ~= string.rep("0", conf.challenge_difficulty) then
		return serve_challenge(ip)
	end
	local exp = ngx.time() + conf.challenge_ttl
	local secure = ngx.var.scheme == "https" and "; Secure" or ""
	ngx.header["Set-Cookie"] = COOKIE .. "=" .. exp .. "." .. sign(ip .. "|" .. exp)
		.. "; Path=/; Max-Age=" .. conf.challenge_ttl .. "; HttpOnly; SameSite=Lax" .. secure
	ngx.header["Cache-Control"] = "no-store"
	return ngx.redirect(r, 302)
end

-- access_by_lua: runs for every request to a host
function M.access()
	if exempt() then
		return
	end
	local ip = ngx.var.remote_addr

	if conf.autoban and dict:get("ban:" .. ip) then
		return ngx.exit(444)
	end

	if conf.challenge_hosts and host_matches(conf.challenge_hosts) then
		if ngx.var.uri == CHALLENGE_PATH then
			return verify_challenge(ip)
		end
		if not valid_pass(ngx.var["cookie_" .. COOKIE], ip) then
			return serve_challenge(ip)
		end
	end
end

-- log_by_lua: counts error answers per IP and bans the ones that get too many
function M.log()
	if not conf.autoban or exempt() then
		return
	end
	-- Exploit probes and scanner tools (NPM_BLOCK_SCANNERS): no real visitor sends these, so one is enough
	if conf.scanner_ban and ngx.var.npm_scan == "1" then
		local ip = ngx.var.remote_addr
		if not dict:get("ban:" .. ip) then
			dict:set("ban:" .. ip, true, conf.autoban_time)
			dict:delete("cnt:" .. ip)
			ngx.log(ngx.WARN, "[npm-autoban] banned ", ip, " for ", conf.autoban_time, "s after an exploit probe: ",
				ngx.var.request_method or "", " ", ngx.var.host or "", ngx.var.uri or "")
		end
		return
	end
	-- A regional policy denial on one name must not ban that visitor from unrelated sites.
	if conf.scoped_geo and ngx.var.npm_geo_denied == "1" then
		return
	end
	local status = ngx.status
	if not conf.autoban_statuses[status] then
		return
	end
	local ip = ngx.var.remote_addr
	local count = dict:incr("cnt:" .. ip, 1, 0, conf.autoban_window)
	if count and count >= conf.autoban_threshold and not dict:get("ban:" .. ip) then
		dict:set("ban:" .. ip, true, conf.autoban_time)
		dict:delete("cnt:" .. ip)
		ngx.log(ngx.WARN, "[npm-autoban] banned ", ip, " for ", conf.autoban_time, "s after ", count,
			" error responses in ", conf.autoban_window, "s (last: ", status, " ", ngx.var.host or "", ngx.var.uri or "", ")")
	end
end

return M
