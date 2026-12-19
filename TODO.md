# TODO

## ⭐ PRIORITY: do these first, in this order

Most important items from every section below, ranked by impact (security → things that break sites → your SSL/streams problems → most-wanted features).

### P1: Security holes still in our code
1. [x] CORS reflects any origin with credentials (CVE-2025-50579): `backend/lib/express/cors.js` → only allow the admin UI origin
2. [x] Custom cert private key logged (#5545): `writeCustomCert()` in `internal/certificate.js` → log only the id
- [x] Remove the initial administrator password and email from first-run logs (#6100)
3. [x] Access-list passwords stored in plain text in DB (#4600) → store nginx-compatible APR1 hashes
- [x] Test all three upgrade migrations twice and warn about irreversible password hashing
4. [x] JWT in `localStorage` (#5549) → HttpOnly SameSite=Strict cookie, UI requests marked with `X-NPM-Client` (CSRF check), `DELETE /api/tokens` logs out
5. [x] Wire the build to `ghcr.io/nekosuneprojectsforks/nginx-full:certbot-node` through `NPM_BASE_IMAGE` (fork patches nginx to 1.31.10)
- [ ] Publish the base, set the variable and verify both NPM architectures use the published image (PR builds now default to the GHCR base too and run the protection smoke test on both architectures; still to confirm on a published run)
- [x] Build a local preview with the pinned fork on both PR runners and test GeoIP through the running app before exporting it
- [x] Bundle a checked image archive, isolated Compose setup and optional Japan block for selected hostnames
6. [x] Admin UI lock-down: `NPM_ADMIN_ALLOWED_IPS` allowlist, `NPM_REQUIRE_2FA=admins|all`, docs for binding port 81 to localhost/LAN (docs → Advanced Config → Securing the Admin UI)
- [x] Clear legacy sessions, keep optional startup features off by default and document admin recovery

### P2: One broken thing takes everything down
7. [x] One broken config blocks every save/renewal/reload → disable only the broken file (section 8, upstream PRs #6092, #6018–#6021)
8. [x] Streams + custom locations crash nginx when the target host is down → runtime DNS for streams and custom locations (regex/exact-match locations with a forward path still resolve at load) → `resolver` in `stream {}` + variables in `proxy_pass` (section 8, PRs #5487, #2714; issues #3295, #3970, #6045, #1807)
- [x] Verify quoted runtime DNS targets, literal and rewritten paths, and unchanged empty-path forwarding
9. [x] Config silently deleted but UI says "Online" → status column now uses nginx's result (offline + error tooltip), set-aside configs marked offline. Still to do: "regenerate all configs" button (PR #6021) (#5735, #5690, #5532) → show real `nginx -t` result (PR #5916) + "regenerate all configs" (PR #6021)
10. [x] Deleting a cert in use breaks all its hosts (#3465, #4288) → already blocked in our code

### P3: Your SSL renewal problem (Cloudflare)
11. [x] Investigate #2881 and keep HTTP-01 challenge tokens out of Force SSL redirects
12. [x] Lock/queue certbot so runs don't clash ("Another instance of Certbot is already running", #2048)
13. [x] Use bundled Cloudflare when available and pin Certbot dependencies to the installed base during plugin installs
14. [x] Back off and alert on renewal failures. Show persisted renewal status, Renew now and Test renewal on Certificates
15. [x] Real visitor IP behind Cloudflare: `NPM_REAL_IP_HEADER=CF-Connecting-IP`
- [x] Allow direct-only mode or an explicit list of trusted proxy addresses for HTTP visitor IPs

### P4: Your port forwarding (Streams) problem
16. [x] Stream ports validated: 80/443/admin/3000 and same-protocol duplicates refused
17. [x] Stream form explains publishing the port in docker-compose (translated for pt, pt-br, et, vi)
18. [ ] ~~Access lists on streams~~ done (PR #5211 + fixes). Still to do: port ranges (#1969), stream SNI routing (#1829, #4119)

### P5: Protection (DDoS / bots / exploits)
19. [x] Rate + connection limits for all hosts: `NPM_RATE_LIMIT`, `NPM_CONN_LIMIT`, `NPM_TRUSTED_IPS`. Still to do: per-host values in the UI (PR #5184)
20. [ ] ~~Static IP blocklist (`NPM_BLOCKED_IPS`) and country blocking (`NPM_GEOIP_BLOCK`/`NPM_GEOIP_ALLOW`)~~ done. Still to do: automatic banning + ban list page (PR #6102)
- [x] Scope GeoIP allow/block to selected names and wildcard subdomains with NPM_GEOIP_HOSTS, including aliases on a single host
- [x] MaxMind databases with your own account: NPM_MAXMIND_ACCOUNT_ID / NPM_MAXMIND_LICENSE_KEY(__FILE), download at start + 12-hour refresh into /data/geoip, or your own .mmdb files there
- [x] Tag every request with country and AS number in access logs ([Geo JP AS2516]), optional X-GeoIP-* headers to apps (NPM_GEOIP_HEADERS)
- [x] Block networks by AS number (NPM_GEOIP_BLOCK_ASN), same host scope and exemptions as countries
- [ ] Show the GeoIP tag in a UI (ban list / traffic page, see #6102 and #5974)
- [x] Enable protection on existing generated HTTP hosts at startup and prevent country denials on selected names from triggering global autobans
21. [x] Bot challenge page (`NPM_BOT_CHALLENGE`, JS proof-of-work) + automatic banning (`NPM_AUTOBAN`). Still to do: CrowdSec bouncer (needs lua-resty-http in base image) and a ban list page in the UI
22. [x] ModSecurity + OWASP CRS: `NPM_WAF=detect|block`, `NPM_WAF_PARANOIA`, `NPM_WAF_HOSTS`, exclusion files (docs → Advanced Config → Web application firewall). Still to do: per-host setting in the UI (section 11 "Protection" tab)

### P6: Most-wanted features
23. [x] Backup download in Settings → Backup (`GET /api/backup`), restore steps in docs. Still to do: restore by upload
24. [ ] Themes + dark mode (#707) (section 1)
25. [ ] Password-lock page for domains + subdomains (section 2)
26. [x] Per-host upload size + upstream timeout. Per-host gzip with opt-in asset compression (#812)
27. [ ] Load balancing (#156; PR #5184), HTTP/3 (#1550; PR #5817)
28. [ ] RTMP forwarding (section 5) and mail proxy (#1110)

### P7: Build
29. [x] GitHub Actions Docker build (this PR)
- [x] Gate both Docker builds on backend tests, schema validation, frontend Vitest and both lint runs
30. [x] Trivy scan in both repos; base image builds to GHCR (docker-nginx-full PR #1); NPM uses it when repository variable `NPM_BASE_IMAGE` is set. Actions pinned to commit SHAs
- [x] Rebuild on `repository_dispatch` type `base-image-updated` using the configured base or upstream fallback

---

Plan for the NekoSune fork of Nginx Proxy Manager. Tick items off as they land.
Each section lists the files to start from.

---

## 1. UI and custom themes

Right now there is only light/dark (`frontend/src/context/ThemeContext.tsx`, saved in localStorage as `tabler-theme`).

- [ ] Change the `Theme` type from `"light" | "dark"` to a theme object (name, base light/dark, colours)
- [ ] Built-in presets (e.g. Default, Midnight, NekoSune pink/purple, AMOLED black, High contrast)
- [ ] Theme editor page under Settings: primary/accent colour, background, card colour, border radius, font
- [ ] Apply themes through Tabler CSS variables (`--tblr-primary`, etc.) instead of per-component CSS
- [ ] Save the theme per user on the server (user meta), not only in localStorage, so it follows you between devices
- [ ] Import/export a theme as JSON
- [ ] Custom logo, app name and favicon
- [ ] Login page background image or colour
- [ ] Compact/dense table mode and adjustable sidebar
- [ ] Dashboard widgets: cert expiry, host counts, stream status
- [ ] New strings go in `frontend/src/locale/src/en.json`

## 2. Password-locked domains (login page instead of browser popup)

Access lists now use `auth_basic` (`backend/templates/_access.conf`), which shows the plain browser popup.
Goal: a themed lock page with a password box that, once unlocked, lets you into the site and its subdomains.

- [ ] New "Password protection" option on proxy hosts (and redirection hosts)
- [ ] Backend auth endpoint (e.g. `/api/gate/verify`) that checks the password and sets a signed cookie
- [ ] nginx `auth_request` to that endpoint; on 401, `error_page` → redirect to the lock page with `?redirect=`
- [ ] Lock page served by NPM, styled with the theme from section 1 (custom title, logo, message)
- [ ] Cookie scope option: this host only, or the whole parent domain (`Domain=.example.com`) so subdomains unlock too
- [ ] Options: session length, "remember me", logout URL, multiple passwords or users per host
- [ ] Rate limit and lockout after too many wrong passwords
- [ ] Hash passwords with bcrypt (already a dependency); never store them in plain text
- [ ] Optional bypass for IPs or LAN ranges (reuse access-list client rules)
- [ ] DB migration (new file, `YYYYMMDDHHMMSS_password_gate.js`) and schema updates in `backend/schema/`
- [ ] Works with websockets and the API paths of the proxied app

## 3. SSL renewal with Cloudflare DNS (certs expiring)

Renewal runs hourly for certificates within 30 days of expiry. The Certificates page shows the latest real attempt and the next eligible retry.

- [ ] Reproduce: Cloudflare DNS challenge cert, then force a renewal and check the logs in `/data/logs` and `/tmp/letsencrypt-log`
- [x] Check that the Cloudflare credentials file is still there and correct before each renewal (`renewLetsEncryptSslWithDnsChallenge`)
- [x] Check the propagation wait (`propagation_seconds`); Cloudflare sometimes needs longer
- [ ] Check that the token has `Zone:DNS:Edit` and `Zone:Zone:Read` for every zone on the cert; show a clear error if not
- [ ] After renewal, read the real expiry from `fullchain.pem` and verify nginx was reloaded (if `reloadAfterRenew()` fails, the old cert stays in use)
- [ ] Startup check: sync `expires_on` in the DB with the actual cert files (they can drift)
- [ ] Hosts proxied through Cloudflare (orange cloud) with HTTP challenge: warn or switch to DNS challenge
- [ ] Support Cloudflare Origin CA certs as a provider (15-year certs, renewable through the API)

### Auto renewal checks
- [ ] Make the check interval and the "renew X days before" setting configurable in Settings
- [x] Retry with backoff and persist the latest attempt, success, error and next eligible time
- [x] Show renewal status on the Certificates page: last attempt, last success, last error, next try
- [ ] Notifications when renewal fails or a cert is under 7 days: Discord webhook (can reuse the Nekumi bot), email, ntfy
- [x] "Renew now" and "Test renewal" (`--dry-run`) buttons
- [ ] Check the live cert served on 443 against the DB (catches "renewed but not loaded")

## 4. Fix port forwarding (Streams)

Template: `backend/templates/stream.conf`, loaded via `include /data/nginx/stream/*.conf` in `docker/rootfs/etc/nginx/nginx.conf`.

- [ ] Reproduce each case: TCP only, UDP only, TCP+UDP, with SSL, IPv6 on/off, domain name vs IP as forward host
- [ ] Forward host as a domain name: nginx resolves it only at start. Add `resolver` and use a variable in `proxy_pass` so DNS changes apply
- [ ] Check `reuseport` on both IPv4 and IPv6 listens (can fail with "address already in use")
- [ ] Make sure saving a stream rebuilds the config and reloads nginx, and shows the `nginx -t` error in the UI if it fails
- [ ] Check port conflicts with 80/81/443 and with other streams before saving
- [ ] Docs/UI note: stream ports also have to be published in `docker-compose.yml` (most "broken" reports are this)
- [ ] Port ranges (e.g. `27015-27030`) for game servers
- [ ] Options: `proxy_timeout`, `proxy_connect_timeout`, `proxy_protocol`, UDP `proxy_responses`
- [ ] Load balancing across several upstreams
- [ ] Status column: is the port actually listening and is the upstream reachable
- [ ] Per-stream access rules (allow/deny IP)

## 5. RTMP forwarding

The fork builds `nginx-rtmp-module`. Wait for publication and a verified NPM build before starting the UI.

- [ ] Build our own base image with `nginx-rtmp-module`. Fork: [NekoSuneProjectsForks/docker-nginx-full](https://github.com/NekoSuneProjectsForks/docker-nginx-full), plan in its `TODO.md`
- [ ] Build with `BASE_IMAGE=ghcr.io/nekosuneprojectsforks/nginx-full:certbot-node` once that image exists
- [ ] Add an `rtmp {}` block to `nginx.conf` that includes `/data/nginx/rtmp/*.conf`
- [ ] New "RTMP" host type: listen port, application name, stream key protection
- [ ] Push/relay to several targets at once (Twitch, YouTube, Kick, another server), i.e. multistreaming
- [ ] Optional HLS/DASH output served through a normal proxy host
- [ ] Optional recording to `/data/rtmp/recordings`
- [ ] `on_publish` auth hook to the backend so only valid stream keys can push
- [ ] Stats page (`rtmp_stat`) shown in the UI
- [ ] DB migration, API routes, schema and a frontend page like Streams
- [ ] Publish port 1935 in compose and update the docs

## 6. More nginx features that are missing

- [ ] Rate limiting per host (`limit_req` / `limit_conn`)
- [ ] Custom error pages (404/502/503) using the theme
- [ ] Maintenance mode toggle per host
- [ ] Load balancing / multiple upstreams per proxy host with health checks
- [ ] Gzip / Brotli toggle and cache settings per host
- [ ] Response header editor (add/remove headers, CORS presets, security headers preset)
- [ ] `client_max_body_size` and timeout fields in the UI instead of custom config
- [x] GeoIP country allow/block
- [ ] Real-IP from Cloudflare (`set_real_ip_from` + `CF-Connecting-IP`) toggle
- [ ] Wildcard / catch-all default host settings
- [ ] HTTP/3 (QUIC): the base image already has `http_v3_module`, so it only needs a template option + UDP 443 published
- [ ] mTLS (client certificate) option
- [ ] Config preview: show the generated nginx config before saving
- [ ] Backup and restore of all hosts, certs and settings

## 7. Other bugs and cleanup

- [ ] Go through open upstream issues and pick the ones that affect us: https://github.com/NginxProxyManager/nginx-proxy-manager/issues
- [ ] One broken host config should not stop every other host from reloading
- [ ] Clearer errors in the UI when `nginx -t` fails (show the line and the host)
- [ ] Log viewer: search, filtering and live tail
- [ ] Check that the ARM64 image works on the Raspberry Pi 5
- [ ] Windows: document running it with Docker Desktop / WSL2
- [ ] Keep the fork in sync with upstream `develop` (weekly merge)

## 8. Nginx code review: bugs found

Found by reading the templates (`backend/templates/`), the baked-in config (`docker/rootfs/etc/nginx/`) and `backend/internal/nginx.js`.

### High: these break things
- [x] Isolate broken config files on nginx validation failure and mark affected hosts offline
- [x] Stream hosts use a quoted variable and the stream resolver.
- [x] Custom locations use runtime DNS except non-prefix locations with a forward path.
- [x] Check reserved and duplicate stream ports before saving
- [x] Support `NPM_REAL_IP_HEADER=CF-Connecting-IP` when behind Cloudflare

### Medium: wrong behaviour
- [ ] **Custom locations forward different headers from the main location.** `_location.conf` sends `X-Forwarded-For $remote_addr`, which drops the proxy chain, and `X-Forwarded-Proto $scheme`, while `proxy.conf` uses `$proxy_add_x_forwarded_for` and `$x_forwarded_proto`. Custom locations should just `include conf.d/include/proxy.conf`-style headers
- [ ] **Custom locations lose `X-Served-By`** and any server-level `add_header`. `add_header` in a location replaces all inherited ones. The same happens to `add_header` lines in a host's Advanced config: they disappear in `location /` because `proxy.conf` has its own `add_header`. Fix with a shared headers include, or move `X-Served-By` to a `more_set_headers`
- [ ] **Advanced config `proxy_set_header` at server level is ignored** inside `location /` for the same reason (nginx inheritance). Document it, or add a "headers" field that goes into every location
- [ ] **WebSocket `Connection` header.** Templates pass `$http_connection` straight through. Use the standard `map $http_upgrade $connection_upgrade` so normal requests get keep-alive and upgrades get `upgrade`
- [ ] **HSTS always sends `preload`**, even without `includeSubDomains`, which preload requires. Make max-age, subdomains and preload separate options (`_hsts_map.conf`)
- [ ] **The `_hsts_map.conf` `map` is pasted into every host file.** It works only because each copy is identical. Move it into the baked-in config once
- [ ] **Redirection hosts** accept codes 300–308, including 300, 304 and 305, which aren't real redirects. Limit to 301/302/303/307/308 and add a "keep query string only" option
- [ ] **Dead hosts (404)** can't show a custom page. Add a custom HTML / theme page
- [ ] **Default site** has no option for a custom 443 page; it always drops the handshake (`ssl_reject_handshake`). Add "show default page on HTTPS too" using a self-signed or wildcard cert
- [x] Per-host gzip supports JS, CSS, JSON, XML, SVG and plain text when enabled. Existing hosts inherit the global configuration.
- [ ] **`proxy_set_header Accept-Encoding ""`** is set globally, so upstream compression is always turned off. Make it optional
- [ ] **Asset caching (`assets.conf`)** caches 404s and ignores `Set-Cookie`/`Cache-Control` from the app, which can serve stale or wrong files. Make the cache time configurable, stop caching 404s, and add a "purge cache" button
- [ ] **Block-exploits rules** (`block-exploits.conf`) are old regexes (e.g. `concat.*\(`) that block normal URLs on some apps. Make each group (SQL, file injection, user agents) toggleable per host, and log matches
- [ ] **The DHE ciphers in `ssl-ciphers.conf` never get used** because no `ssl_dhparam` is set. Remove them or generate dhparam on first start
- [ ] **No OCSP stapling** (`ssl_stapling on; ssl_stapling_verify on;`) for Let's Encrypt certs
- [ ] **Stream SSL** only works for TCP. Show that in the UI and stop letting a cert be picked for UDP-only streams
- [ ] **When `nginx -t` fails, the error is only stored in `meta.nginx_err`.** Show it clearly on the host row, with a link to the `.err` file contents

### Missing features (nginx side, not already listed in section 6)
- [ ] Per-host `client_max_body_size` (global is hard-coded at 2000m) and proxy timeouts (hard-coded at 90s)
- [ ] Per-host proxy buffering on/off (needed for SSE/streaming apps and big downloads)
- [ ] Upstream HTTPS options: `proxy_ssl_verify`, `proxy_ssl_server_name` (SNI), and custom CA, for backends with self-signed certs
- [ ] Forward path and "strip path prefix" on the main location, not only on custom locations
- [ ] Per-host access/error log toggle and log level, plus log rotation size settings
- [ ] IP allow/deny on streams (TCP/UDP)
- [x] `proxy_protocol` support on HTTP hosts and streams (for HAProxy, Cloudflare Spectrum, game servers) (HTTP hosts done: `NPM_PROXY_PROTOCOL` adds ports 8080/8443; streams still to do)
- [ ] Internal "auth_request" forwarding to external auth (Authelia, Authentik, Cloudflare Access) as a simple option
- [ ] Custom upstream `Host` header override
- [ ] Bot/AI-crawler blocking preset (user-agent list) and `robots.txt` override
- [ ] `stub_status` page for nginx connection stats on the dashboard
- [ ] "Test config" button that runs `nginx -t` and shows the output
- [ ] Bulk enable/disable/delete hosts

## 9. Upstream open issues and PRs (checked 2026-12-05)

From [NginxProxyManager/nginx-proxy-manager](https://github.com/NginxProxyManager/nginx-proxy-manager).
**PRs:** all 217 open ones were read via git: commit message, changed files, and for the vague ones the new files and migrations they add. Titles/discussions weren't readable from here, so descriptions are from the code.
**Issues:** all 650 open issues read from the GitHub API export (titles, labels, reactions; bodies of the key ones). Grouped below by topic and sorted by votes.

Tip: many PRs can be cherry-picked straight into the fork: `git fetch upstream pull/<n>/head:pr-<n>`.

### Issues: all 650 open ones read (2026-12-05)
Read from the GitHub API export (9 pages, 832 items = 650 issues + 182 PRs). Sorted by reactions; `r` = reactions. Items already planned in sections 1–8, 11, 12 are marked with the section.

#### Security bugs (fix first; checked against our code)
- [x] **#4509** Restrict credentialed CORS to the UI and configured origins
- [x] **#5545** Log only the custom certificate ID and omit credentials from renewal responses and audits
- [x] **#4600** Migrate access-list passwords to APR1 and reuse hashes in htpasswd
- [x] **#5549** HttpOnly UI cookies, client header and Bearer compatibility
- [ ] #5207 Force-SSL redirect runs before the access list, leaking which hosts exist (PR #5208)
- [ ] #4984 Basic auth allows plain-HTTP password submit when the IP is allowed; #5009 mixed-content warning on the auth page
- [ ] #4336 Redact secrets in log files; #3816 encrypt DNS API keys (section 12)
- [ ] #5595 Config injection via `forward_host`: our schema now restricts it; add a test to prove it
- [x] #5478 CVE-2026-40519 RCE through DNS credentials in `setup.js`: already fixed in our code (credentials no longer go through a shell)
- [x] #5749 Non-admins injecting raw nginx via Advanced config: already fixed (`internal/host.js` admin-only check). Keep it covered by tests
- [x] #5963 Base image hookup for the fork with OpenResty patched to nginx 1.31.10. Check the published digest and scan results before deployment.
- [ ] #2640 "Admin interface is insecure" (5r), #4434 CI trust, #5857 "NPM contacting Azure" (it's the IP-ranges fetch; make it optional and documented)

#### Most-wanted features (by reactions)
- [ ] #1110 **Proxy mail server** (171r): SMTP/IMAP proxying with STARTTLS. Needs nginx `mail` module (already built in base image: `--with-mail`) + new "Mail host" type
- [ ] #168 **Backup from WebGUI** (158r) + #4373 (33r), #2757, #2109, #4477, #3881, #4752, #4587, #4648, #5810, #5650 → one-click backup/restore + export/import (section 12 "Recovery")
- [x] #168 Require a complete web backup before download, including both volumes and a database snapshot
- [ ] #707 **Dark mode** (136r) + #3538, #2859, #4314, #6079 → section 1 themes
- [ ] #39 **Fail2Ban** (125r) + #1131 CrowdSec (34r), #4475 → section 11 auto-ban / CrowdSec, PR #6102, PR #2677
- [ ] #159 **LDAP** (102r), #4485 AD/LDAP admin login (24r), #1624 OpenID/SAML admin login (44r), #5126 OIDC (35r), #5467, #3201 OAuth2, #3363 passkeys → admin login options (PRs #5513, #5494, #5267)
- [ ] #1550 **HTTP/3 + QUIC** (97r), #2834, #5574 → PR #5817 / #5587; base image already has `http_v3_module`
- [ ] #156 **Load balancing** (71r), #1963 (21r), #4821, #2917, #2840, #5676, #5322 ip_hash, #4584 → PR #5184
- [ ] #768 **Client certificate (mTLS)** (59r), #69 (29r) → PR #5563; #4599, #186 generate `.p12`/PFX (PR #4658)
- [ ] #116 **Rate limiting** (58r) → section 11, PR #5184
- [x] #46 **GeoIP** (52r, 130 comments), #5123 country blocking → section 11, PR #6102
- [ ] #593 **Self-signed certificates** (46r), #4525 managed self-signed CA, #6041 MiniCA
- [ ] #4682 **Anubis** anti-AI-scraper (41r), #4654 PoW/anti-bot (10r), #3611 bad bot blocker → section 11 bot challenge
- [ ] #87 **Custom SSL from a local path/file** (40r), #1911 (21r), #2347 load existing LE certs, #3186 auto-reload on change, #3806, #5638, #5785
- [ ] #437 **SSO in front of sites** (39r), #5241 OIDC access lists → section 2 password lock + forward-auth option
- [ ] #568 FTP scheme (35r), #463 RTSP (18r), #344 SSH+HTTPS on one port (`ssl_preread`), #3796 sslh, #776, #164 sshttp, #4070 sockets, #1117/#1138/#3797 NTLM (Exchange)
- [ ] #245 **"noindex" for search engines** (35r): per-host `X-Robots-Tag` toggle + robots.txt override
- [ ] #1618 **Update an existing custom cert** (34r), #5767, #4499, #4769 replace in place
- [ ] #1829 **SSL + host (SNI) routing for streams** (34r), #4119 SNI-based stream routing (19r) → `ssl_preread` streams
- [ ] #409 **Folders / groups / tags / search** (30r), #3308, #5002, #4445 descriptions, #5214 custom names, #5452 PR → section 1 UI
- [x] #257 **Custom timeouts per host** (32r) → section 8 missing features
- [ ] #1417, #3518, #301, #4820, #5193, #1054, #4700, #6032 **Custom ACME server / EAB** (30r+17r+…); #1909 ZeroSSL, #3034 Google Trust, #4474 Buypass
- [x] #847, #551, #5368 **ModSecurity / Coraza WAF** (30r): ModSecurity + CRS via `NPM_WAF` (section 11)
- [ ] #401 **Access log in the UI** (27r), #2957, #3687 live view, #2395 metrics → PR #5648, PR #5974
- [ ] #1708 **Access lists with dynamic IPs / DDNS hostnames** (26r), #4787, #4351 rDNS, #4990 IPv6 prefix → PR #4386
- [ ] #422 **SSL on default site** (23r), #4255, #622 444 on default → PR #5544
- [ ] #1969 **Stream port ranges** (22r), #4720 → section 4
- [ ] #1605 Disable admin login (19r) (only behind VPN/LAN; risky, make it opt-in)
- [x] #1114 **PROXY protocol** (19r) → PRs #4105, #5511, #4505 (HTTP hosts: `NPM_PROXY_PROTOCOL`)
- [x] #812 gzip per host (16r) → PR #5816
- [x] #1807, #3970, #3295, #6045 Resolve stream and supported custom location targets at runtime (see P2 exceptions)
- [x] #677 Configurable renewal interval (13r), #5483 short-lived certs → section 3
- [ ] #4133, #4817 Angie (nginx fork) support (13r)
- [ ] #1919 Host static content (12r) + #58 → "Static site" host type
- [ ] #218 **Maintenance status page** (12r), #4646 default error pages, #1855 custom 404, #5950 custom 403, #4822, #4028 → themed error/maintenance pages (section 6)
- [ ] #1089 DNS alias challenge (10r), #4690 manual DNS-01 (10r), #813, #5328/#5412 `dns-persist-01`, #4062 RFC2136, #3176 DuckDNS aliases
- [ ] #4621 Certs for bare IP addresses (10r)
- [ ] #921 Add subdomains to an existing cert, #3732 edit DNS challenge options, #4526/#5367/#6031 edit DNS credentials later, #5652 shared DNS provider profiles
- [ ] #1587, #3960 **Duplicate/clone hosts**, #1263 bulk select, #4834/#5623/#5482/#6084/#5811 **apply a cert to many hosts at once**, #5360 mass-delete unused certs (PR #5443)
- [ ] #841 Wake-on-LAN for streams, #3284 retry offline streams
- [ ] #2388 `worker_processes`, #2166 `worker_connections`, #4444 `worker_rlimit_nofile`, #4453 `map_hash_max_size` settings
- [ ] #5036 custom host icons, #5477/#5526 instance name, #5679 dashboard, #5138 system monitor, #4544/#4294 homepage of all hosts, #5705 show cert on hosts list, #5703 show custom-config badge
- [ ] #4539, #3682, #5581 run admin under a sub-path; #4717 panel-only (no bundled nginx); #3651/#2330/#5112/#4387 HA / multiple replicas
- [ ] #4558 Punycode for IDN domains, #5236 post-quantum certs, #3357 ECH, #5411 disable TLS 1.2, #3354/#2147/#5569 RSA vs ECDSA + key sizes (PR #6106)
- [ ] #4420, #5444 bare-metal install; #3922, #5394 Podman; #5122 RISC-V; #3510 ARMv6; #3768 armv7 32K pages; #5752 AlmaLinux image; #4027 image too big
- [ ] #5004, #3983 DDNS client built in; #4402 Tailscale certs; #4054 CAA record generation
- [ ] #5175 directives after `proxy.conf` include, #4915 config templates/snippets, #4594 global snippets, #5761 reusable access rules, #3628 custom config for streams
- [ ] #2895, #3460, #4705, #4595, #4982, #3669, #991 **access lists per custom location** (PR #5282); #4761, #5850, #6037 multiple access lists per host; #5125 access lists on streams (PR #5211)
- [ ] #5277, #3846, #4971, #5708 notes on access-list entries (PR #5540); #3857 add many IPs at once
- [x] #5586 Trust `X-Forwarded-For` toggle; #5374 use real IP for IP ACLs; #1358, #3267, #4029, #3337 real IP (Cloudflare, IPv6, streams) → section 8 Cloudflare real IP (HTTP: `NPM_TRUSTED_PROXIES` with cloudflare/tailscale/private/loopback + `NPM_REAL_IP_HEADER`; streams still to do)
- [ ] #4492 `proxy_ssl_verify off` checkbox (section 8)
- [ ] #5541 stream descriptions (PR #6049), #4829 empty port field, #5604 bind to a host IP, #4122/#2969/#5094/#4369/#5832/#2516/#3842/#4004/#4796 custom ports per host (PR #4127)

#### Bugs: SSL / Let's Encrypt / Cloudflare (your expiring certs)
- [x] #2881 Serve real HTTP-01 tokens through the ACME webroot even with Force SSL
- [x] Keep live hosts running during DNS issuance and restore HTTP host configs before the final reload on success or failure
- [ ] #2011 SSL certificate error (32r, 148c), #3324 internal error on new cert (21r, 82c), #2713 (75c), #396 renew Internal Error (73c), #1816 "Renew now" internal error (40c), #3979 auto-renew Internal Error, #1856, #2267 all renewals fail
- [x] #2048 Serialize Certbot and prevent overlapping issuance, renewal and deletion on the same certificate
- [x] #4636, #2381 Use the bundled matching Cloudflare plugin without a runtime install
- [ ] #4635, #3305, #3599, #4625, #3824 Verify provider-specific API and import failures against live services
- [x] #5719, #5606, #4655 Preserve pinned Certbot, pyOpenSSL, cryptography and josepy versions during DNS plugin installs
- [ ] #2440, #2997, #4641, #4408, #5258 Check other plugin installation and network issues
- [x] #3925, #3624 Detect broken Certbot symlinks and document restoration without guessing archive versions
- [ ] #4511 deleting + re-adding wildcard errors
- [x] #3251, #5202 Exclude deletion during renewal, ignore deleted rows and handle failed revocation of expired certificates
- [x] #3465, #4288, #4818 **Deleting a cert in use breaks all hosts** → block delete while in use
- [x] #184, #2950, #516 Preserve Force SSL, HTTP/2 and HSTS on first create with a new certificate and clear them on detach across proxy, redirection and 404 hosts
- [x] #1625, #4661 Keep ACME challenges on HTTP when Force SSL is active
- [x] #3944 Use HTTP only for webroot issuance and renewal
- [x] #5698 Exempt HTTP-01 tokens from the generated GeoIP rules while keeping other paths protected
- [ ] #5561 `ssl_verify_client on` blocks ACME; #4500 can't disable `.well-known` protection; #210 `.well-known` not passed to backend (MTA-STS)
- [x] #3954 Distinguish container connectivity failures from incoming HTTP challenge failures
- [ ] #4415, #5635, #3863 Investigate IPv6 routing with live ACME validation
- [x] #4711 Pass explicit propagation seconds to Certbot on issuance, renewal and dry runs (including zero)
- [x] #3968 Refresh credentials inside the Certbot queue and preserve legacy file-only credentials
- [x] Filter duplicate DNS credentials from host and audit metadata on read and write. Keep the original on the certificate for renewal.
- [ ] #4450, #5655 Reusable credential references and a saved-credentials indicator without exposing secrets
- [x] #2054, #6089 Bound generated `nice_name` to 255 characters while retaining every domain
- [x] #4370, #5113, #4416 Include redirection host use in certificate list expansions
- [x] #5704 Preserve the selected certificate while options load. Request a new certificate only after an explicit selection
- [ ] #5135 expiry date timezone; #5849 domain name changed; #4929, #5373 hyphen in FQDN fails; #4562 domain pattern too strict
- [ ] #4140, #4155, #4457, #3752 wrong cert / "unrecognized name"; #4352, #2875 host offline when cert assigned; #5021 dead host ignores SSL
- [ ] DNS plugin breakages: #3432 Porkbun, #4914 Porkbun install, #3871 regru, #4343 INWX, #3644 ClouDNS, #3821 Oracle (PR #5706), #5516 EuroDNS, #5600 Hetzner, #5418 FreeDNS, #3447 websupport, #4200, #1706 netcup, #3544 GoDaddy, #4191 OVH, #2709 Infomaniak, #3098 ACME-DNS, #5786 reg.ru mTLS, #5139 base domain, #5140 deSEC
- [ ] DNS provider requests: #3753 ipv64 (13r), #1106/#2178 All-inkl, #1154 Strato, #3318 AutoDNS, #4340 Squarespace, #4036 NameSilo, #4291 Dreamhost, #2153 Hurricane Electric, #4203 name.com, #961/#2352 FreeDNS, #1295 Servercow, #1795 hosting.de, #3278 cyon, #4649 Openprovider, #4506 simply.com, #5329 Technitium, #4749 Dynv6, #4568, #4543 BIND, #5580 regfish, #5755 Huawei, #5912, #5896, #5942

#### Bugs: proxy hosts / custom locations / nginx config
- [ ] #3512 (32r), #3536, #929, #3508, #5853, #5883 **Custom location takes the host offline / fails silently** → section 8 + PRs #6018–#6021
- [ ] #5735, #5690, #5532, #4767, #4472, #5115 **Config file deleted/not written but UI says Online** → show the real `nginx -t` result (PR #5916) and regenerate button (PR #6021)
- [ ] #6059, #3731, #3474, #4471 `hsts_header` / `map not allowed here` errors (PR #6085, #4262)
- [ ] #5960, #4453 map hash bucket size
- [ ] #4011, #1003, #3980, #2675, #4799 `proxy_set_header Host` overrides don't work (PRs #5881, #5551)
- [ ] #1225, #5344, #4421, #5335 `host.docker.internal` / hosts file not resolved; #2197 Podman names; #1021, #5653, #4695 502 after containers restart (IP changed) → runtime DNS (PR #5487)
- [ ] #4423, #5191, #4592, #4316 **Cache Assets** caches cookies/error pages/takes site offline (PR #6090, #5815)
- [ ] #914 413 Request Entity Too Large → per-host body size (PR #4217)
- [ ] #2173, #2608, #311, #4688, #3961 random 502/504
- [ ] #5503, #4680, #4681, #5491, #5699 WebSocket failures (HTTP/2, large headers, custom ports, lost after restart)
- [ ] #4364, #4104, #3391, #383 (71c), #4178, #1671 (IPv6), #6081 (RFC1918 behind NAT), #5867 autofill, #4573 deleting list in use → **access list bugs**
- [ ] #4080 (24r) redirection hosts can't be set up, #6027 strips `https:`, #3204 wildcard redirects, #5266, #3352 308 for POST
- [ ] #4083 regex scheme broken, #3678 `location /` in advanced lands on default page, #4258 too many redirects, #4231, #4102, #4225 sub-path problems, #3976 custom location port ignored
- [ ] #3439 underscores in headers, #2690 CORS, #2434 wrong MIME types, #4567 PATCH blocked, #1962/#5178 slow large transfers (buffering), #4182 memory leak, #4626 high CPU
- [ ] #5486 `proxy_buffer_size` in custom config deletes it; #4759 `_location.conf` fix; #4716

#### Bugs: streams (your "port forwarding broken")
- [x] #3295 **Web UI fails to start when a stream host is unavailable**, #3970 unreachable upstream prevents start, #6045 → resolver in `stream {}` (section 8 top fix)
- [ ] #2124, #4687 (Proxmox LXC), #4556 Streams UI error 500, #4704 stream with SSL "must NOT have additional properties", #5599 visual issue, #3337 real IP on streams, #1449 IPv6

#### Bugs: startup / upgrade / database / install
- [ ] #2750 (61r, 87c) **`bind() to 0.0.0.0:80 failed (13: Permission denied)`**, #5897, #5852, #1775, #3174, #6063 port 81 duplicate
- [ ] #4610 (33r) 2.12.4 broke startup, #5719, #5319, #5548, #4957, #4947, #5106, #5144, #5410, #3237 bad gateway on 81 after update, #5658, #4845, #4657, #4478, #3328, #5085, #5607 "API not healthy", #5517, #5323 first-run setup lock, #4983 capital letters in email (PR #5915)
- [ ] #2889, #2773 s6-rc errors, #4623 resolvers.conf missing, #5895 `/tmp/nginx` missing (PR #5914), #5918 PID not found, #5632 segfault, #4613/#4782 Proxmox LXC hangs, #4129 TrueNAS, #3252 PUID warnings, #5379 arm/v8 manifest
- [ ] #3070 **update wiped the database**, #3610 crash resets to empty, #4942 migrations corrupt, #4811, #4877, #4134, #4991 Postgres SSL, #4548 Postgres hashing, #4677 standard DB env vars (PR #4678), #4627
- [ ] #4064 IP-ranges fetch blocked (GFW) hangs startup; make it optional/timeout
- [ ] #3136, #2014, #4448, #4174 dashboard host counts wrong; #5609, #3158 sorting (PR #5629); #5406 mobile menu; #5620 frontend 200 for unknown paths; #5297 white screen; #4447 timezone; #5104, #5492 delete dialogs (PR #5565)
- [ ] #5451 2FA recovery code (PR #5700), #5198 TOTP API login, #4852 JWT for web auth, #4781 login loop, #4788, #230/#4331/#4949 password reset docs

#### Questions / support (no code change; maybe docs/FAQ)
#898, #341 API docs (PR #3726 Postman / swagger), #582, #2037, #3431, #1191, #3771, #4585, #4948, #5465, #5505, #3850, #4541, #4708, #4756, #4814, #4936, #5286, #5376, #5674, #5657, #5097, #5894, #6006, #4570 NPMplus, #4038, #5683/#5940 spam

### PRs: nginx config / templates (most useful for us)
- [ ] #6092 Take broken hosts offline in `bulkGenerateConfigs` (same as section 8 "One broken config blocks every save")
- [ ] #5916 Show nginx config errors for proxy hosts in the UI
- [x] #2714 Use variables for `proxy_pass` (fixes custom locations to stopped containers)
- [ ] #4348, #1844 Use `$proxy_add_x_forwarded_for` / proper headers in custom locations
- [ ] #5890 Bracket IPv6 hosts in custom locations
- [ ] #5697 Custom locations take precedence over the cached-asset regex
- [ ] #6090 Don't cache asset responses that set a cookie
- [ ] #5815 Configurable asset cache lifetime per host
- [x] #5816 Per-host gzip controls
- [ ] #5714 Fix invalid HSTS policy (`preload` without `includeSubDomains`)
- [ ] #6085 Keep the old `$hsts_header` variable working
- [ ] #4262 Move the per-host `map` into the baked-in config once
- [ ] #5881 Preserve forwarded Host; #5551 `use_http_host` flag; #3247 Host should be `$proxy_host`
- [ ] #3929 Real IP from `X-Forwarded-For` instead of `X-Real-IP`; #3589, #3819 forwarded proto handling
- [x] #2038 Exempt HTTP-01 tokens from Force SSL
- [ ] #5208 Check access list before the force-SSL redirect; #3325, #4275, #5117 `force-ssl.conf` fixes
- [ ] #2816 Include custom config inside `location /`
- [ ] #5914 Recreate `/tmp/nginx/body` before `nginx -t`
- [ ] #6101 Reload nginx after the first IP ranges fetch
- [ ] #5544 SSL for the default site
- [ ] #5587 HTTP/3 support
- [ ] #6062 Configurable HTTPS port for proxy host links
- [ ] #5672 Admin UI port 81 → 8081 (check what this really changes before taking it)
- [ ] #2611 Better handling when listen port isn't 80/443

### PRs: streams / load balancing
- [ ] #3841 Streams: least-connections and `max_fails` with several upstreams
- [ ] #4105, #5511 `proxy_protocol` for proxy hosts and streams
- [ ] #6049 Names for streams
- [ ] #5212 Custom ports
- [ ] #5727, #4505 Load balancing (with translations)

### PRs: SSL / certificates
- [ ] #6106 RSA 3072/4096 key sizes; #6105 fix ECDSA label (P-384); #4762 key type via env vars
- [ ] #5348 Paste PEM content for custom certs; #4311 "add custom certificate" button
- [ ] #5377 Edit certificates; #5443 Bulk delete unused/expired certs
- [ ] #5716 Auto-pick cert from typed domains; #5717 warn when the cert doesn't cover the domains
- [ ] #5959 Don't return raw nginx output from cert uploads; #6089 cert `nice_name` length
- [ ] #5706 Replace the Oracle Cloud DNS plugin (it blocks certbot updates)
- [ ] DNS plugin updates: #6104 Dynadot, #5396 Hostinger, #5479 DNSPod, #5509 netcup, #5568 Simply.com, #4772 Beget, #4684, #5663

### PRs: login / users / security
- [ ] SSO / OIDC: #5513 (OAuth2/OIDC + RBAC), #5494 (OIDC base URL, auto-provisioning), #5797, #5868, #5968, #6056
- [ ] #5267 Passkeys / WebAuthn
- [ ] #5700 Disable 2FA with a recovery code; #5146 render the TOTP QR locally (don't send the secret to a third party); #4345 2FA enable bug
- [x] #6100 Stop logging the initial admin password
- [ ] #5915 Case-insensitive emails
- [ ] #5282 Access lists on custom locations

### PRs: UI (fits section 1)
- [ ] #5526 Custom instance name / page title
- [ ] #4975 Clone a proxy host
- [ ] #5452 Group labels for proxy hosts; #5625 base-domain filter chips
- [ ] #5715 Paste a full URL and auto-split scheme/host/port
- [ ] #5565 Show item details in delete confirmations; #5629 table sorting fixes; #5566 null avatar guard
- [ ] #5369 Dark code editor selection; #5681 locale picker scroll; #5956 Button refactor
- [ ] #5648 Proxy host log summary + log viewer "since" filter

### PRs: API / backend
- [ ] #5570 `VERBOSE_ERRORS` env var; #6087 name the unknown key on API rejects
- [ ] #4978 Query hosts by domain; #5461 compile AJV schemas once (perf); #4425 swagger fixes
- [ ] #5742, #6065 Trim whitespace in domains / location paths
- [ ] #6047 Queue state validation and boot migrations; #6086 cert log test without writable `/data`

### PRs: translations (take as needed)
#6109/#6110 Arabic, #6111 Japanese, #6042 Slovak, #6088 German name, #5907 Uzbek, #5898 Norwegian, #5885 Swedish, #5729 Dutch, #5682 Hungarian, #5633 Latvian, #5582 Persian, #5358 Vietnamese, #5148 Irish, #5088 Chinese, #4976 Brazilian Portuguese

### Big feature PRs hidden behind vague commit messages (found by reading their code)
These are the most valuable ones for the fork. Several overlap with sections 4, 6, 8, 11 and 12.
- [ ] **#6102 "NPM Plus"** (184 files): live traffic dashboard, uptime monitors for every host, **IP ban list + fail2ban-style auto-ban** for exploit probes and error floods, whitelist that never bans LAN, **GeoIP country block/allow**, notification channels (email + others), access-list rule comments. Covers most of section 11's banning/monitoring. Best candidate to pull in whole or in parts
- [ ] **#5184** Rate limiting (`limit_req`) + rate-limit options + **load balancing** (`least_conn`, upstreams), with UI fields (commit says "Portuguese locale", but it's this)
- [ ] **#5974** Traffic statistics: log parser, GeoIP lookup, local or InfluxDB storage, traffic panel in the UI
- [ ] **#6018, #6019, #6020, #6021** (same author, stacked): nginx error "blame" (which host broke `nginx -t`), host status column, startup config validation, **upstream DNS discovery and health checks**, custom location modes, and a **"regenerate all configs"** button. Directly fixes section 8's "one broken config blocks every save" and the stream/custom-location DNS problems
- [x] **#5487** `dynamic_upstream_resolve` option: resolve upstream hostnames at runtime with `resolver` (the stream/custom-location crash fix)
- [ ] **#5211** Access lists on **streams** (`_access_stream.conf`)
- [ ] **#5563** **mTLS**: client CA certificates on access lists, "drop unauthorized" on proxy hosts; **#4658** script to make `.p12` client certs
- [ ] **#5817** **HTTP/3 / QUIC** per proxy host (`http3_listener.conf`, alt-svc headers); also **#5587**
- [ ] **#4505, #1882** `proxy_protocol` for proxy hosts + load-balancer IP (also #4105, #5511)
- [ ] **#4217** Per-host `client_max_body_size`
- [ ] **#4218** SSL key type choice (RSA/ECDSA), custom `ssl_ciphers`/`ssl_dhparam`/`ssl_ecdh_curve`, and **default server** flag per host
- [ ] **#5975** **API tokens** (personal access tokens with scopes, expiry, revoke, audit, step-up auth) + directive-injection protections
- [ ] **#2677** **CrowdSec bouncer** as an s6 service inside the NPM container (section 11)
- [ ] **#5702** DNS provider management: NPM creates the DNS records for your hosts (Selectel only so far; could add Cloudflare)
- [ ] **#4386** DDNS resolver: access lists that allow a dynamic-DNS hostname (home IP that changes)
- [ ] **#4127** Custom HTTP/HTTPS listen ports; **#5933** detect which ports are really published
- [ ] **#5634** Tencent EdgeOne CDN IP ranges for real-IP (same idea as the Cloudflare fix)
- [ ] **#5540** Notes/comments on access list IP rules
- [ ] **#4967** External DNS-change monitor (Python side container); probably skip, #6020 does it in-app

### PRs to skip
- Dependabot bumps (#6071, #6073, #6074, #6094, #6095, #6096): we get these by syncing upstream
- **#5968**: rewrites the backend in **Go** (SSO with SAML/OIDC, sessions). Not mergeable into the Node backend; only use it as a design reference for SSO
- **#5630** (340 files) and **#5707**, **#5887**: large mixed bundles; check for single useful commits only
- Pre-2024 PRs against the old `frontend/js` / `global/` layout (#323 to ~#4166, e.g. #1353, #2104, #2220, #3494 spam, #2621 Snyk bump): no longer apply
- Branch-sync / "retry CI" PRs with tiny or no changes (#3121, #3945, #4974, #5147, #5149, #5182, #5302, #5637, #5639)

## 10. Build and release (fork)

- [x] GitHub Actions Docker image build, amd64 + arm64, pushed to GHCR (PR #1)
- [ ] Make the GHCR package public
- [ ] Tag releases (`v2.17.1-neko.1`, ...) so the workflow publishes versioned images
- [ ] Build the custom base image (for RTMP) in Actions too, see the `docker-nginx-full` fork's `TODO.md`
- [x] Run backend `node --test` and the frontend vitest in Actions on PRs
- [x] Update the README with our image name and the fork's extra features

## 11. DDoS and exploit protection

Honest limit first: nginx on your own box can stop **Layer 7** floods (lots of HTTP requests) and slow attacks, but **Layer 3/4** floods (UDP/SYN floods that fill your internet line) have to be stopped before they reach you: Cloudflare proxy (orange cloud), your host's DDoS filter, or a VPS/tunnel in front. Plan for both.

Needs modules from the `docker-nginx-full` fork (see its `TODO.md` section 7).

### Protection levels per host (UI)
- [ ] New "Protection" tab on proxy hosts with presets: **Off / Basic / Strong / Under attack**, plus custom values
- [ ] Global defaults in Settings, overridable per host
- [ ] "Under attack" button on the dashboard that switches every host (or chosen hosts) to the strongest level at once

### Layer 7 rate limiting (built into nginx)
- [x] `limit_req_zone` per IP (`$binary_remote_addr`) with per-host rate and burst (`limit_req ... burst=N nodelay`) (`NPM_RATE_LIMIT`, global; per host is part of the Protection tab)
- [x] `limit_conn` per IP and per host (max connections at once) (`NPM_CONN_LIMIT`)
- [x] Separate, stricter limits for login/API paths (`/login`, `/wp-login.php`, `/api/`) (`NPM_LOGIN_RATE_LIMIT`, POSTs to login-like paths)
- [ ] Return `429` with a themed "slow down" page
- [x] Whitelist IPs/ranges that are never limited (your own IP, LAN, monitoring) (`NPM_TRUSTED_IPS`)
- [x] Must use the real visitor IP behind Cloudflare first (section 8 "Real visitor IP is wrong"), or everyone gets limited as one Cloudflare IP (also Tailscale, Cloudflare Tunnel, VPS forwarders via PROXY protocol)

### Slow attacks (Slowloris, slow POST)
- [x] Tighten `client_header_timeout`, `client_body_timeout`, `send_timeout`, `keepalive_timeout` (now 90s globally) for protected hosts (`NPM_CLIENT_TIMEOUT`, all but keepalive)
- [ ] Limit `large_client_header_buffers` and `client_max_body_size` per host (global is 2000m)
- [x] `reset_timedout_connection on` (with `NPM_CLIENT_TIMEOUT`)

### Bot challenge page ("checking your browser")
- [x] Lua JavaScript / proof-of-work challenge (OpenResty Lua is already in the base image): visitor solves it once, gets a signed cookie, then passes freely (`NPM_BOT_CHALLENGE`)
- [ ] Only show it in "Under attack" mode or to IPs over the rate limit
- [ ] Skip for verified search engines and for API/websocket paths (option)
- [ ] Themed like the password lock page (section 2); can share the same cookie-signing code
- [ ] Optional captcha (Turnstile / hCaptcha) instead of proof-of-work

### Automatic banning
- [ ] **CrowdSec** integration (nginx Lua bouncer + CrowdSec agent reading `/data/logs/*`): shared blocklists plus auto-bans for scanners, brute force and floods
- [x] Simple built-in option without CrowdSec: Lua `lua_shared_dict` ban list for IPs that keep hitting limits, ban time configurable (`NPM_AUTOBAN`; one exploit probe bans with `NPM_BLOCK_SCANNERS`)
- [ ] Fail2ban-friendly log format option, and docs for running fail2ban on the host (bans are in /data/logs/autoban.log now)
- [ ] Banned IP list page in the UI with unban button (the data is there: `npm-protect bans` / `unban` over the local socket)
- [x] IPv6 limits and bans per /64, not per address
- [x] Bans survive restarts (/data/nginx/autoban), repeat offenders 1h → 1 day → 1 week (`NPM_AUTOBAN_MAX_TIME`), ban log
- [x] `npm-protect bans|unban|status` command
- [x] Known-bad IP blocklists without an account: `NPM_BLOCKLISTS=spamhaus,firehol,https://...`, refreshed by the backend, private/Tailscale ranges never blocked
- [ ] Auto "under attack" mode, ban-wave alerts to the webhook, verified Googlebot/Bingbot skip the challenge
- [ ] Stream (TCP/UDP) protection: blocked IPs, blocklists, bans, country blocking, per-IP connection limits

### Exploit / attack filtering (WAF)
- [x] **ModSecurity + OWASP Core Rule Set**: Off / Detect only / Block, paranoia level 1–4, scoped by host name with `NPM_WAF_HOSTS` (env vars; a per-host UI field is part of the Protection tab above)
- [x] Rule exclusions: `/data/nginx/custom/modsecurity_before.conf` / `modsecurity_after.conf` (per path or host with `ctl:` rules; CRS plugins for Nextcloud/WordPress can be included there)
- [ ] Replace or extend `block-exploits.conf` (old regexes, see section 8) with CRS
- [x] Block common scanner paths: `/.env`, `/.git`, `wp-admin` on non-WordPress hosts, `phpmyadmin`, `/cgi-bin` (`NPM_BLOCK_SCANNERS`: secrets, VCS, exploit paths, dumps; not wp-admin/phpmyadmin/cgi-bin, which real sites use)
- [x] Block bad/empty user agents and known vulnerability scanners (sqlmap, nikto, masscan, zgrab) (scanner tools and Log4Shell; empty user agents are allowed, many API clients send none)
- [x] Block request methods the app doesn't use (`TRACE`, `TRACK`, `CONNECT`) (plus `DEBUG`)
- [ ] Security headers preset: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, optional CSP
- [x] GeoIP country block / allow per host (GeoIP2 module is already in the base image)

### Streams (TCP/UDP port forwards)
- [ ] `limit_conn` in the `stream {}` block per IP for each stream
- [ ] Per-stream allow/deny and GeoIP country block
- [ ] Note in the UI: UDP game-server floods can't really be stopped by nginx; use a provider with DDoS filtering

### Monitoring and alerts
- [ ] Dashboard: requests/sec, 429s, blocked requests, top IPs, top countries (from logs or `stub_status` / Lua counters)
- [ ] Discord webhook alert when a host gets a spike or "Under attack" turns on (can go to the Nekumi bot)
- [ ] Optional auto "Under attack" when requests/sec passes a threshold, auto-off after it calms down

### Upstream items already covering parts of this
- [ ] Docker-nginx-full PR #3 (ModSecurity) and #8 (CrowdSec bouncer), issues #17, #26: both in the base image now; ModSecurity is wired up (`NPM_WAF`), the CrowdSec bouncer isn't yet
- [ ] NPM PR #6090 (don't cache responses that set cookies) and the block-exploits notes in section 8

## 12. Hardening against backdoors, malware and takeover

Section 11 handles floods and exploit requests. This section is about stopping someone getting *in*: taking over NPM, planting a backdoor in your nginx config, or using your sites to spread malware. NPM can block bad traffic, but it can't clean malware off the apps behind it; those still need their own updates and scans.

### Lock down the NPM admin panel (biggest risk: whoever owns NPM owns every site)
- [ ] Don't publish port 81 to the internet. Bind it to LAN/VPN only (`127.0.0.1:81:81` or Tailscale/WireGuard) and document it in the compose example
- [x] Admin IP allowlist via NPM_ADMIN_ALLOWED_IPS
- [x] Force 2FA for admins via NPM_REQUIRE_2FA
- [ ] Passkeys (upstream PR #5267)
- [ ] Login rate limit + lockout, and alert on failed logins (Discord)
- [ ] Session timeout and "log out all sessions"
- [ ] Optional: put the admin UI behind its own password-lock page or SSO (section 2, upstream SSO PRs)
- [x] Stop logging the initial admin password (upstream PR #6100)
- [ ] Audit log alerts: notify when a user, access list, cert or Advanced config changes

### Stop config backdoors
- [ ] Only admins can edit Advanced config (raw nginx). Non-admin users must never inject directives (upstream `AGENTS.md` rule; recheck `backend/internal/` and `backend/lib/access`)
- [ ] Block dangerous directives in Advanced config even for admins unless "I know what I'm doing" is ticked: `load_module`, `lua_*`/`*_by_lua*`, `include` outside `/data/nginx/custom`, `alias`/`root` to system paths, `proxy_pass` to `unix:` sockets
- [ ] File integrity check: hash every file NPM writes in `/data/nginx/` and `/data/nginx/custom/`; warn in the UI if something changed them outside NPM
- [ ] Show a diff of the generated config when a host is saved, and keep config history so you can roll back
- [ ] Validate every user value that reaches a template (upstream already does this; add tests for new fields from this fork)

### Protect secrets
- [ ] Encrypt DNS provider credentials (Cloudflare tokens etc.) at rest in the database, key from an env var/Docker secret
- [ ] Hide credentials in API responses and the UI after saving (upstream PR #5630 touches this)
- [ ] Docs: use Cloudflare tokens scoped to `Zone:DNS:Edit` for one zone, never the Global API Key
- [ ] `chmod 600` on `/data/letsencrypt`, `/data/custom_ssl`, `/etc/letsencrypt` private keys; check on startup
- [ ] Support Docker secrets (`*_FILE` env vars) for DB passwords and JWT keys

### Container hardening (docs + compose example)
- [ ] Never mount the Docker socket into NPM
- [ ] `security_opt: [no-new-privileges:true]`, `cap_drop: [ALL]` + `cap_add: [NET_BIND_SERVICE, CHOWN, SETUID, SETGID, DAC_OVERRIDE]` (test which are really needed)
- [ ] Read-only root filesystem with `tmpfs` for `/tmp`, `/run`, `/var/lib/nginx` (test with s6)
- [ ] Separate Docker network for NPM and the apps; don't use `network_mode: host`
- [ ] Resource limits (CPU/memory/pids) so a flood or bug can't take down the whole server

### Block attacks that use NPM as a path in
- [ ] SSRF guard: warn or block forward hosts like `169.254.169.254` (cloud metadata), `127.0.0.1:81` (NPM's own admin) and the Docker host gateway, unless allowed
- [ ] Host header protection: catch-all default server returns 444 for unknown hosts (already on 443; make sure for 80 too)
- [ ] Request smuggling: reject requests with both `Content-Length` and `Transfer-Encoding`, keep nginx up to date (fork base image)
- [ ] Open redirect: validate redirection host targets; no user-controlled `$arg_*` in `return` targets
- [ ] Upload protection: optional ClamAV scan of uploads via ModSecurity (`@inspectFile`) on chosen hosts
- [ ] Block execution-style requests to upload folders (e.g. `.php` under `/uploads/`, `/wp-content/uploads/`) as a per-host preset. Stops webshells planted in upload folders from running
- [ ] Honeypot paths (`/wp-admin` on non-WordPress, `/.env`, `/admin.php`): any hit = instant ban (ties into section 11 ban list)
- [ ] Block outbound: optional `proxy_pass` allowlist so a compromised config can't send traffic to random internet hosts

### TLS hardening
- [ ] TLS 1.2+ only (already), drop the unused DHE ciphers (section 8), add OCSP stapling
- [ ] Option for TLS 1.3 only per host
- [ ] Warn in the UI when a host has no cert, an expired cert, or "Force SSL" off
- [ ] CAA record check: warn if the domain has no CAA record limiting who can issue certs

### Supply chain (our own builds)
- [ ] Trivy (or Grype) scan of the built image in GitHub Actions; fail on critical CVEs, upload results to the Security tab
- [ ] CodeQL / Semgrep on backend and frontend code
- [ ] Sign images with cosign and publish an SBOM (`docker/build-push-action` supports `sbom: true`, `provenance: true`)
- [ ] Pin GitHub Actions to commit SHAs, not tags
- [ ] Dependabot for the fork too (npm + GitHub Actions + Docker base image)
- [ ] Verify the base image digest; build from our own `docker-nginx-full` fork

### Recovery
- [ ] Scheduled backups of `/data` and `/etc/letsencrypt` (encrypted), with restore tested
- [ ] One-click "rebuild all configs from database" to wipe any tampered config files (upstream PR #6021 area)
- [ ] Incident checklist in docs: rotate admin passwords, JWT key, DNS tokens; revoke and reissue certs

---

### Rules to keep in mind
- Every query and migration must work on SQLite, MySQL/MariaDB and Postgres
- Migrations are append-only; add new ones, never edit old ones
- API changes need matching `backend/schema/` updates (`yarn validate-schema`)
- Anything user-supplied that ends up in an nginx template must be validated and escaped
- Run `yarn lint` in `backend/` and `frontend/` before committing
