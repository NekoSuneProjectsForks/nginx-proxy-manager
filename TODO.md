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

- [ ] Build our own base image (fork of `docker-nginx-full`) with `nginx-rtmp-module`, or load it as a dynamic module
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
- [ ] HTTP/3 (QUIC) if the base image supports it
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

## 8. Build and release (fork)

- [x] GitHub Actions Docker image build, amd64 + arm64, pushed to GHCR (PR #1)
- [ ] Make the GHCR package public
- [ ] Tag releases (`v2.17.1-neko.1`, ...) so the workflow publishes versioned images
- [ ] Build the custom base image (for RTMP) in Actions too
- [ ] Run backend `node --test` and the frontend vitest in Actions on PRs
- [ ] Update the README with our image name and the fork's extra features

---

### Rules to keep in mind
- Every query and migration must work on SQLite, MySQL/MariaDB and Postgres
- Migrations are append-only; add new ones, never edit old ones
- API changes need matching `backend/schema/` updates (`yarn validate-schema`)
- Anything user-supplied that ends up in an nginx template must be validated and escaped
- Run `yarn lint` in `backend/` and `frontend/` before committing
