-- Automatic banning and the bot challenge page for NPM hosts.
-- Configured from NPM_AUTOBAN* / NPM_BOT_CHALLENGE* env vars by
-- /etc/s6-overlay/s6-rc.d/prepare/47-protection.sh, which writes npm_protect_conf.lua.
--
-- Autoban: an address that gets too many error answers (404 scans, 403s, 429 rate limits, ...)
--   in a short window is refused for a while. Like fail2ban, but inside nginx. IPv6 visitors
--   are banned per /64 network, since one connection usually has billions of addresses.
--   Repeat offenders get longer bans. Bans are saved in /data and survive restarts.
-- Bot challenge: browsers solve a small proof-of-work in JavaScript once, then get a signed
--   cookie for a day. Scripts and bots that don't run JavaScript never reach the site.

-- The prepare script only installs hooks and a config when Lua protection is enabled.
local ok, conf = pcall(require, "npm_protect_conf")
if not ok then
	if not tostring(conf):find("module 'npm_protect_conf' not found", 1, true) then error(conf) end
	local function noop() end
	return { access = noop, log = noop, init_worker = noop, api = noop }
end
local sha256 = require("resty.sha256")
local str = require("resty.string")

local dict = ngx.shared.npm_protect
local bans = ngx.shared.npm_bans
local M = {}

local CHALLENGE_PATH = "/.npm-challenge/verify"
local COOKIE = "npm_pass"
-- Ban length multipliers for the 1st, 2nd and 3rd+ ban within LEVEL_MEMORY: 1h, 1 day, 1 week
local ESCALATION = { 1, 24, 168 }
local LEVEL_MEMORY = 30 * 86400

----------------------------------------------------------------------------------------------
-- Addresses

-- "2001:db8::1" -> { 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }, or nil when it isn't IPv6
local function v6_groups(s)
	if type(s) ~= "string" or not s:find(":", 1, true) or s:find("[^%x:]") then
		return nil
	end
	local function split(x)
		local t = {}
		if x == "" then
			return t
		end
		for g in (x .. ":"):gmatch("([^:]*):") do
			t[#t + 1] = g
		end
		return t
	end
	local parts
	local head, tail = s:match("^(.-)::(.*)$")
	if head then
		if tail:find("::", 1, true) then
			return nil
		end
		local h, t = split(head), split(tail)
		local fill = 8 - #h - #t
		if fill < 1 then
			return nil
		end
		parts = h
		for _ = 1, fill do
			parts[#parts + 1] = "0"
		end
		for _, g in ipairs(t) do
			parts[#parts + 1] = g
		end
	else
		parts = split(s)
	end
	if #parts ~= 8 then
		return nil
	end
	for i, g in ipairs(parts) do
		if not g:match("^%x%x?%x?%x?$") then
			return nil
		end
		parts[i] = tonumber(g, 16)
	end
	return parts
end

local function v4_valid(s)
	local a, b, c, d = (s or ""):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then
		return false
	end
	for _, n in ipairs({ a, b, c, d }) do
		if tonumber(n) > 255 then
			return false
		end
	end
	return true
end

-- What a ban applies to: the IPv4 address, or the IPv6 /64 ("2001:db8:0:1::/64")
local function ban_key(ip)
	if v4_valid(ip) then
		return ip
	end
	local g = v6_groups(ip)
	if not g then
		return nil
	end
	return string.format("%x:%x:%x:%x::/64", g[1], g[2], g[3], g[4])
end
M.ban_key = ban_key

local function client_key()
	return ban_key(ngx.var.remote_addr) or ngx.var.remote_addr
end

----------------------------------------------------------------------------------------------
-- Bans

local function event(kind, key, seconds, detail)
	-- Read by the backend for alerts, and by people: one line per event
	local f = io.open(conf.ban_log, "a")
	if f then
		f:write(os.date("!%Y-%m-%dT%H:%M:%SZ"), "\t", kind, "\t", key or "-", "\t", tostring(seconds or 0), "\t",
			(string.gsub(detail or "", "[\t\r\n]", " ")), "\n")
		f:close()
	end
end

local function ban(key, reason)
	if bans:get("ban:" .. key) then
		return
	end
	local level = (bans:get("lvl:" .. key) or 0) + 1
	local seconds = conf.autoban_time * (ESCALATION[level] or ESCALATION[#ESCALATION])
	seconds = math.max(conf.autoban_time, math.min(seconds, conf.autoban_max_time))
	bans:set("ban:" .. key, ngx.time() + seconds, seconds)
	bans:set("lvl:" .. key, level, LEVEL_MEMORY)
	dict:delete("cnt:" .. key)
	ngx.log(ngx.WARN, "[npm-autoban] banned ", key, " for ", seconds, "s (ban ", level, "): ", reason)
	event("ban", key, seconds, reason)
end

-- Saved as "ban <key> <expiry>" and "lvl <key> <level> <expiry>" lines
local function save_bans()
	local now = ngx.time()
	local lines = {}
	for _, k in ipairs(bans:get_keys(0)) do
		local kind, key = k:match("^(%a+):(.+)$")
		local value = bans:get(k)
		if kind == "ban" and value and value > now then
			lines[#lines + 1] = "ban\t" .. key .. "\t" .. value
		elseif kind == "lvl" and value then
			local ttl = bans:ttl(k)
			if ttl and ttl > 0 then
				lines[#lines + 1] = "lvl\t" .. key .. "\t" .. value .. "\t" .. (now + math.floor(ttl))
			end
		end
	end
	local tmp = conf.ban_file .. ".tmp"
	local f, err = io.open(tmp, "w")
	if not f then
		ngx.log(ngx.ERR, "[npm-autoban] can't save bans: ", err)
		return
	end
	f:write(table.concat(lines, "\n"), #lines > 0 and "\n" or "")
	f:close()
	os.rename(tmp, conf.ban_file)
end

local function load_bans()
	local f = io.open(conf.ban_file, "r")
	if not f then
		return
	end
	local now = ngx.time()
	for line in f:lines() do
		local kind, key, value, expiry = line:match("^(%a+)\t([^\t]+)\t(%d+)\t?(%d*)$")
		value = tonumber(value)
		if kind == "ban" and value and value > now then
			bans:add("ban:" .. key, value, value - now)
		elseif kind == "lvl" and value and tonumber(expiry) and tonumber(expiry) > now then
			bans:add("lvl:" .. key, value, tonumber(expiry) - now)
		end
	end
	f:close()
end

----------------------------------------------------------------------------------------------
-- Saved bans

-- init_worker_by_lua: one worker loads the saved bans and saves them every few seconds
function M.init_worker()
	if ngx.worker.id() ~= 0 then
		return
	end
	if conf.autoban then
		ngx.timer.at(0, function(premature)
			if not premature then
				load_bans()
			end
		end)
		ngx.timer.every(conf.ban_save_interval, function(premature)
			if not premature then
				save_bans()
			end
		end)
	end
end

----------------------------------------------------------------------------------------------
-- Bot challenge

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

-- Cookie: "<expiry>.<signature of client|expiry>". The client is the IPv4 address or the
-- IPv6 /64, so IPv6 privacy addresses changing within a network keep the pass.
local function valid_pass(cookie, client)
	if not cookie then
		return false
	end
	local exp, sig = cookie:match("^(%d+)%.([%w_-]+)$")
	exp = tonumber(exp)
	if not exp or exp < ngx.time() then
		return false
	end
	return sig == sign(client .. "|" .. exp)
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

local function serve_challenge(client)
	local ts = ngx.time()
	local challenge = ts .. "." .. sign("challenge|" .. client .. "|" .. ts)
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

local function verify_challenge(client)
	local args = ngx.req.get_uri_args(10)
	local c, n = args.c, args.n
	local r = safe_return_path(args.r)
	if type(c) ~= "string" or type(n) ~= "string" or not n:match("^%d+$") or #n > 12 then
		return serve_challenge(client)
	end
	local ts, sig = c:match("^(%d+)%.([%w_-]+)$")
	ts = tonumber(ts)
	-- The challenge must be ours, for this client, and less than 5 minutes old
	if not ts or ngx.time() - ts > 300 or sig ~= sign("challenge|" .. client .. "|" .. ts) then
		return serve_challenge(client)
	end
	if sha256_hex(c .. n):sub(1, conf.challenge_difficulty) ~= string.rep("0", conf.challenge_difficulty) then
		return serve_challenge(client)
	end
	local exp = ngx.time() + conf.challenge_ttl
	local secure = ngx.var.scheme == "https" and "; Secure" or ""
	ngx.header["Set-Cookie"] = COOKIE .. "=" .. exp .. "." .. sign(client .. "|" .. exp)
		.. "; Path=/; Max-Age=" .. conf.challenge_ttl .. "; HttpOnly; SameSite=Lax" .. secure
	ngx.header["Cache-Control"] = "no-store"
	return ngx.redirect(r, 302)
end

----------------------------------------------------------------------------------------------
-- Request hooks

-- access_by_lua: runs for every request to a host
function M.access()
	if exempt() then
		return
	end
	local client = client_key()

	if conf.autoban and bans:get("ban:" .. client) then
		return ngx.exit(444)
	end

	if conf.challenge_hosts and host_matches(conf.challenge_hosts) then
		if ngx.var.uri == CHALLENGE_PATH then
			return verify_challenge(client)
		end
		if not valid_pass(ngx.var["cookie_" .. COOKIE], client) then
			return serve_challenge(client)
		end
	end
end

-- log_by_lua: counts error answers per client and bans the ones that get too many
function M.log()
	if not conf.autoban or exempt() then
		return
	end
	local client = client_key()
	local what = (ngx.var.request_method or "") .. " " .. (ngx.var.host or "") .. (ngx.var.uri or "")
	-- Exploit probes and scanner tools (NPM_BLOCK_SCANNERS): no real visitor sends these, so one is enough
	if conf.scanner_ban and ngx.var.npm_scan == "1" then
		return ban(client, "exploit probe: " .. what)
	end
	-- A regional policy denial on one name must not ban that visitor from unrelated sites.
	if conf.scoped_geo and ngx.var.npm_geo_denied == "1" then
		return
	end
	local status = ngx.status
	if not conf.autoban_statuses[status] then
		return
	end
	local count = dict:incr("cnt:" .. client, 1, 0, conf.autoban_window)
	if count and count >= conf.autoban_threshold then
		ban(client, count .. " error answers in " .. conf.autoban_window .. "s, last " .. status .. " " .. what)
	end
end

----------------------------------------------------------------------------------------------
-- Control API on the local socket /run/nginx/npm-protect.sock (used by `npm-protect`)

function M.api()
	local action = ngx.var.uri:match("^/(%a+)$")
	local args = ngx.req.get_uri_args(5)
	ngx.header["Content-Type"] = "text/plain; charset=utf-8"
	if action == "bans" then
		local now = ngx.time()
		for _, k in ipairs(bans:get_keys(0)) do
			local key = k:match("^ban:(.+)$")
			local expiry = key and bans:get(k)
			if expiry and expiry > now then
				ngx.say(key, "\t", expiry - now, "\t", bans:get("lvl:" .. key) or 1)
			end
		end
		return
	elseif action == "unban" and ngx.req.get_method() == "POST" then
		local key = ban_key(args.ip) or (type(args.ip) == "string" and args.ip:match("^[%x:]+::/64$") and args.ip)
		if not key then
			ngx.status = 400
			return ngx.say("not an IP address")
		end
		local banned = bans:get("ban:" .. key)
		bans:delete("ban:" .. key)
		bans:delete("lvl:" .. key)
		dict:delete("cnt:" .. key)
		if conf.autoban then
			save_bans()
		end
		if banned then
			event("unban", key, 0, "by npm-protect")
		end
		return ngx.say(banned and "unbanned " or "not banned: ", key)
	elseif action ~= "status" then
		ngx.status = 404
		return ngx.say("unknown command")
	end
	local count = 0
	for _, k in ipairs(bans:get_keys(0)) do
		if k:sub(1, 4) == "ban:" then
			count = count + 1
		end
	end
	ngx.say("banned\t", count)
end

return M
