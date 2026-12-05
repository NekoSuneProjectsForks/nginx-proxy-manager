# TODO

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

Renewal lives in `backend/internal/certificate.js`: `processExpiringHosts()` runs every hour and renews Let's Encrypt certs expiring within 30 days. Failures are only logged, so certs quietly expire.

- [ ] Reproduce: Cloudflare DNS challenge cert, then force a renewal and check the logs in `/data/logs` and `/tmp/letsencrypt-log`
- [ ] Check that the Cloudflare credentials file is still there and correct before each renewal (`renewLetsEncryptSslWithDnsChallenge`)
- [ ] Check the propagation wait (`propagation_seconds`); Cloudflare sometimes needs longer
- [ ] Check that the token has `Zone:DNS:Edit` and `Zone:Zone:Read` for every zone on the cert; show a clear error if not
- [ ] After renewal, read the real expiry from `fullchain.pem` and verify nginx was reloaded (if `reloadAfterRenew()` fails, the old cert stays in use)
- [ ] Startup check: sync `expires_on` in the DB with the actual cert files (they can drift)
- [ ] Hosts proxied through Cloudflare (orange cloud) with HTTP challenge: warn or switch to DNS challenge
- [ ] Support Cloudflare Origin CA certs as a provider (15-year certs, renewable through the API)

### Auto renewal checks
- [ ] Make the check interval and the "renew X days before" setting configurable in Settings
- [ ] Retry failed renewals with backoff, and record each attempt
- [ ] Show renewal status on the Certificates page: last attempt, last success, last error, next try
- [ ] Notifications when renewal fails or a cert is under 7 days: Discord webhook (can reuse the Nekumi bot), email, ntfy
- [ ] "Renew now" and "Test renewal" (`--dry-run`) buttons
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

Needs `nginx-rtmp-module`, which isn't in the base image (`nginxproxymanager/nginx-full:certbot-node`).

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
- [ ] GeoIP country allow/block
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
- [ ] **One broken config blocks every save.** `configure()` in `internal/nginx.js` runs `nginx -t` *before* writing the new config, and `reload()` runs it again. If any other host or stream is already broken, every save, cert renewal and reload fails. Fix: find and disable the broken file (rename to `.err`) and carry on, or test only the new file
- [ ] **Streams with a hostname crash nginx.** `stream.conf` uses `proxy_pass {{ forwarding_host }}:{{ forwarding_port }}` with a literal name, and the `stream {}` block in `nginx.conf` has no `resolver` (`resolvers.conf` is only included in `http {}`). If the target container or hostname is down or unresolvable, `nginx -t` fails, which takes everything down (see above). Fix: include the resolvers in `stream {}` and `set` a variable for the upstream so it's resolved at runtime. This is probably the main reason port forwarding "is completely broken"
- [ ] **Custom locations have the same problem.** `_location.conf` uses `proxy_pass {{ forward_scheme }}://{{ forward_host }}:...` literally, while the main location uses `$server` variables. A custom location pointing at a stopped container breaks `nginx -t` for every host. Use variables the same way as `proxy.conf`
- [ ] **Stream ports aren't checked.** You can set `incoming_port` to 80, 81, 443 or a port another stream already uses. nginx then fails on bind. Validate in `internal/stream.js` and show the error
- [ ] **Real visitor IP is wrong behind Cloudflare.** `nginx.conf` sets `real_ip_header X-Real-IP`, but Cloudflare sends `CF-Connecting-IP`, so logs, access lists and rate limits see Cloudflare's IP. Add a per-host or global "Behind Cloudflare" toggle that uses `CF-Connecting-IP` with the Cloudflare ranges already in `ip_ranges.conf`. Access lists with IP rules don't work properly behind Cloudflare until this is fixed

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
- [ ] **`gzip on` but no `gzip_types`**, so only `text/html` is compressed; JS, CSS, JSON and SVG aren't. Add a sensible `gzip_types` list and a per-host toggle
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
- [ ] `proxy_protocol` support on HTTP hosts and streams (for HAProxy, Cloudflare Spectrum, game servers)
- [ ] Internal "auth_request" forwarding to external auth (Authelia, Authentik, Cloudflare Access) as a simple option
- [ ] Custom upstream `Host` header override
- [ ] Bot/AI-crawler blocking preset (user-agent list) and `robots.txt` override
- [ ] `stub_status` page for nginx connection stats on the dashboard
- [ ] "Test config" button that runs `nginx -t` and shows the output
- [ ] Bulk enable/disable/delete hosts

## 9. Build and release (fork)

- [x] GitHub Actions Docker image build, amd64 + arm64, pushed to GHCR (PR #1)
- [ ] Make the GHCR package public
- [ ] Tag releases (`v2.17.1-neko.1`, ...) so the workflow publishes versioned images
- [ ] Build the custom base image (for RTMP) in Actions too, see the `docker-nginx-full` fork's `TODO.md`
- [ ] Run backend `node --test` and the frontend vitest in Actions on PRs
- [ ] Update the README with our image name and the fork's extra features

---

### Rules to keep in mind
- Every query and migration must work on SQLite, MySQL/MariaDB and Postgres
- Migrations are append-only; add new ones, never edit old ones
- API changes need matching `backend/schema/` updates (`yarn validate-schema`)
- Anything user-supplied that ends up in an nginx template must be validated and escaped
- Run `yarn lint` in `backend/` and `frontend/` before committing
