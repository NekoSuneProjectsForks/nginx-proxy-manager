---
outline: deep
---

# Advanced Configuration

## Running processes as a user/group

By default, the services (nginx etc) will run as `root` user inside the docker container.
You can change this behaviour by setting the following environment variables.
Not only will they run the services as this user/group, they will change the ownership
on the `data` and `letsencrypt` folders at startup.

```yml
services:
  app:
    image: 'jc21/nginx-proxy-manager:{{VERSION}}'
    environment:
      PUID: 1000
      PGID: 1000
    # ...
```

This may have the side effect of a failed container start due to permission denied trying
to open port 80 on some systems. The only course to fix that is to remove the variables
and run as the default root user.

## Best Practice: Use a Docker network

For those who have a few of their upstream services running in Docker on the same Docker
host as NPM, here's a trick to secure things a bit better. By creating a custom Docker network,
you don't need to publish ports for your upstream services to all of the Docker host's interfaces.

Create a network, ie "scoobydoo":

```bash
docker network create scoobydoo
```

Then add the following to the `docker-compose.yml` file for both NPM and any other
services running on this Docker host:

```yml
networks:
  default:
    external: true
    name: scoobydoo
```

Let's look at a Portainer example:

```yml
services:

  portainer:
    image: portainer/portainer
    privileged: true
    volumes:
      - './data:/data'
      - '/var/run/docker.sock:/var/run/docker.sock'
    restart: unless-stopped

networks:
  default:
    external: true
    name: scoobydoo
```

Now in the NPM UI you can create a proxy host with `portainer` as the hostname,
and port `9000` as the port. Even though this port isn't listed in the docker-compose
file, it's "exposed" by the Portainer Docker image for you and not available on
the Docker host outside of this Docker network. The service name is used as the
hostname, so make sure your service names are unique when using the same network.

## Docker Healthcheck

The `Dockerfile` that builds this project does not include a `HEALTHCHECK` but you can opt in to this
feature by adding the following to the service in your `docker-compose.yml` file:

```yml
healthcheck:
  test: ["CMD", "/usr/bin/check-health"]
  interval: 10s
  timeout: 3s
```

## Docker File Secrets

This image supports the use of Docker secrets to import from files and keep sensitive usernames or passwords from being passed or preserved in plaintext.

You can set any environment variable from a file by appending `__FILE` (double-underscore FILE) to the environmental variable name.

```yml
secrets:
  # Secrets are single-line text files where the sole content is the secret
  # Paths in this example assume that secrets are kept in local folder called ".secrets"
  DB_ROOT_PWD:
    file: .secrets/db_root_pwd.txt
  MYSQL_PWD:
    file: .secrets/mysql_pwd.txt

services:
  app:
    image: 'jc21/nginx-proxy-manager:{{VERSION}}'
    restart: unless-stopped
    ports:
      # Public HTTP Port:
      - '80:80'
      # Public HTTPS Port:
      - '443:443'
      # Admin Web Port:
      - '81:81'
    environment:
      # These are the settings to access your db
      DB_MYSQL_HOST: "db"
      DB_MYSQL_PORT: 3306
      DB_MYSQL_USER: "npm"
      # DB_MYSQL_PASSWORD: "npm"  # use secret instead
      DB_MYSQL_PASSWORD__FILE: /run/secrets/MYSQL_PWD
      DB_MYSQL_NAME: "npm"
      # If you would rather use Sqlite, remove all DB_MYSQL_* lines above
      # Uncomment this if IPv6 is not enabled on your host
      # DISABLE_IPV6: 'true'
    volumes:
      - ./data:/data
      - ./letsencrypt:/etc/letsencrypt
    secrets:
      - MYSQL_PWD
    depends_on:
      - db

  db:
    image: 'linuxserver/mariadb'
    restart: unless-stopped
    environment:
      MYSQL_ROOT_PASSWORD__FILE: /run/secrets/DB_ROOT_PWD
      MYSQL_DATABASE: 'npm'
      MYSQL_USER: 'npm'
      MYSQL_PASSWORD__FILE: /run/secrets/MYSQL_PWD
      TZ: 'Australia/Brisbane'
    volumes:
      - ./mariadb:/config
    secrets:
      - DB_ROOT_PWD
      - MYSQL_PWD
```


## Disabling IPv6

On some Docker hosts IPv6 may not be enabled. In these cases, the following message may be seen in the log:

> Address family not supported by protocol

The easy fix is to add a Docker environment variable to the Nginx Proxy Manager stack:

```yml
    environment:
      DISABLE_IPV6: 'true'
```

## Disabling IP Ranges Fetch

By default, NPM fetches IP ranges from CloudFront and Cloudflare during application startup. In environments with limited internet access or to speed up container startup, this fetch can be disabled:

```yml
    environment:
      IP_RANGES_FETCH_ENABLED: 'false'
```

## Custom Nginx Configurations

If you are a more advanced user, you might be itching for extra Nginx customizability.

NPM has the ability to include different custom configuration snippets in different places.

You can add your custom configuration snippet files at `/data/nginx/custom` as follow:

 - `/data/nginx/custom/root_top.conf`: Included at the top of nginx.conf
 - `/data/nginx/custom/root.conf`: Included at the very end of nginx.conf
 - `/data/nginx/custom/http_top.conf`: Included at the top of the main http block
 - `/data/nginx/custom/http.conf`: Included at the end of the main http block
 - `/data/nginx/custom/events.conf`: Included at the end of the events block
 - `/data/nginx/custom/stream.conf`: Included at the end of the main stream block
 - `/data/nginx/custom/server_proxy.conf`: Included at the end of every proxy server block
 - `/data/nginx/custom/server_redirect.conf`: Included at the end of every redirection server block
 - `/data/nginx/custom/server_stream.conf`: Included at the end of every stream server block
 - `/data/nginx/custom/server_stream_tcp.conf`: Included at the end of every TCP stream server block
 - `/data/nginx/custom/server_stream_udp.conf`: Included at the end of every UDP stream server block
 - `/data/nginx/custom/server_dead.conf`: Included at the end of every 404 server block

Every file is optional.


## X-FRAME-OPTIONS Header

You can configure the [`X-FRAME-OPTIONS`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options) header
value by specifying it as a Docker environment variable. The default if not specified is `deny`.

```yml
  ...
  environment:
    X_FRAME_OPTIONS: "sameorigin"
  ...
```

## Customising logrotate settings

By default, NPM rotates the access- and error logs weekly and keeps 4 and 10 log files respectively.
Depending on the usage, this can lead to large log files, especially access logs.
You can customise the logrotate configuration through a mount (if your custom config is `logrotate.custom`):

```yml
  volumes:
    ...
    - ./logrotate.custom:/etc/logrotate.d/nginx-proxy-manager
```

For reference, the default configuration can be found [here](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/develop/docker/rootfs/etc/logrotate.d/nginx-proxy-manager).

## Enabling the geoip2 module

NPM loads the module itself when it finds a GeoIP database (see [MaxMind GeoIP databases](#maxmind-geoip-databases-your-own-account)). Otherwise, to enable the geoip2 module, you can create the custom configuration file `/data/nginx/custom/root_top.conf` and include the following snippet:

```
load_module /usr/lib/nginx/modules/ngx_http_geoip2_module.so;
load_module /usr/lib/nginx/modules/ngx_stream_geoip2_module.so;
```

## Auto Initial User Creation

Setting these environment variables will create the default user on startup, skipping the UI first user setup screen:

```yml
    environment:
      INITIAL_ADMIN_EMAIL: my@example.com
      INITIAL_ADMIN_PASSWORD: mypassword1
```

## Disable Nginx Resolver

On startup, we generate a resolvers directive for Nginx unless this is defined:

```yml
    environment:
      DISABLE_RESOLVER: true
```

In this configuration, all DNS queries performed by Nginx will fall to the `/etc/hosts` file
and then the `/etc/resolv.conf`.


## Changing the Admin UI port from 81 to something else

First, add an env var to your docker compose file:
```yml
    environment:
      NPM_ADMIN_PORT: '8000'
```

And you'll probably want to expose that port as well

```yml
    ports:
      - '8000:8000'
```

Then you'll be able to access admin UI at `http://localhost:8000`

## Securing the Admin UI

Anyone who can log in to the admin UI controls every site behind it, so keep it off the public internet.

### Only publish port 81 to your own network

Bind the admin port to localhost, a LAN address or a VPN address instead of every interface:

```yml
    ports:
      - '80:80'
      - '443:443'
      # Only reachable from this machine (use an SSH tunnel or a VPN to get to it)
      - '127.0.0.1:81:81'
      # ...or only from your LAN address, e.g.
      # - '192.168.1.10:81:81'
```

### Allow only certain IPs

`NPM_ADMIN_ALLOWED_IPS` is a comma separated list of IP addresses or CIDR ranges. Anyone else gets `403` on the admin port. The container won't start if an entry isn't a valid address.

```yml
    environment:
      NPM_ADMIN_ALLOWED_IPS: '192.168.1.0/24,10.8.0.0/24'
```

### Require two-factor authentication

`NPM_REQUIRE_2FA` makes 2FA mandatory: `admins` for admin users only, or `all` for every user. Users who haven't turned 2FA on can still log in and set it up from their profile, but every other action is refused until they do.

```yml
    environment:
      NPM_REQUIRE_2FA: 'admins'
```

### Recover admin access

Keep SSH access open when changing these settings. If you get a 403, cannot
enrol in 2FA or nginx fails to start, remove `NPM_ADMIN_ALLOWED_IPS` and
`NPM_REQUIRE_2FA` from Compose and its environment files. Temporarily publish
only `127.0.0.1:81:81` for the admin port. Recreate the service with
`docker compose up -d --force-recreate app` (replace `app` with your service).
A restart alone keeps the old environment. Connect with
`ssh -L 8181:127.0.0.1:81 user@server` and open `http://127.0.0.1:8181`.
Correct the allowlist and enrol an administrator before restoring the policy.
Removing the policy does not reset an already enrolled account's second factor.


### Using the admin UI from another address

The API only accepts browser requests from the admin UI's own address. If you load the UI from a different origin (for example a dashboard that embeds it), list that origin:

```yml
    environment:
      CORS_ALLOWED_ORIGINS: 'https://npm.example.com'
```

The admin UI keeps its login in an HttpOnly cookie, so scripts on the page can't read it. Scripts and tools that call the API with `Authorization: Bearer <token>` work as before.

## Troubleshoot certificate renewals

In **Certificates**, check **Last error** and **Next try** before retrying. Use
**Test renewal (--dry-run)** to check a repair without changing the live certificate.
It still performs real challenges. **Renew now** requests a live certificate.

- **HTTP-01** requires inbound TCP port 80. Check every public A and AAAA record,
  including any proxy in front of NPM. Force SSL and the built-in GeoIP rules
  exempt HTTP-01 tokens. Check custom redirects, blocklists and external access
  policies separately. DNS-01 is an option for sites that cannot expose port 80.
- **DNS-01** uses a temporary credentials file. Its absence between runs is normal
  for certificates with credentials in the database. For Cloudflare, check the
  token's zone scope and any source IP filter. For a missing TXT record, check
  the authoritative nameservers and propagation time. Do not paste tokens into
  logs or support tickets.
- **Network unreachable** during a connection to the ACME directory calls for
  checking DNS and outbound HTTPS from inside the container. Opening another
  inbound port will not fix that connection.
- **Expected a symlink** usually follows a copy that dereferenced Certbot's links.
  Back up the current files and database before making repairs. Inspect the
  affected directory with `docker compose exec app ls -l /etc/letsencrypt/live/npm-27/`
  (replace `27` with the certificate ID). Restore a consistent backup of
  `/etc/letsencrypt` with NPM stopped, preserving the relative links from `live/`
  to `archive/` and the matching `renewal/` configuration. Use a symlink-preserving
  backup such as tar without `--dereference`. Do not guess archive numbers or
  overwrite a working private key. If there is no good backup, issue a replacement
  and switch the affected hosts before retiring the old certificate.

After a live renewal, verify the expiry served by the public endpoint. Check
`docker compose exec app nginx -t` and the logs if the old certificate is still served.

## Real visitor IP (Cloudflare, Tailscale, VPS and other proxies)

When something forwards traffic to NPM, nginx sees that forwarder's address instead of the visitor's. Logs, access lists, country blocking, rate limits and bans then all hit the forwarder. Tell NPM which forwarders to trust and where they put the visitor's address. Only trusted forwarders can set the address, so visitors can't fake one.

`NPM_TRUSTED_PROXIES` takes IPs, CIDR ranges and these names:

| Name | Covers |
| --- | --- |
| `cloudflare` | Cloudflare's edge ranges (built in, no download needed) |
| `tailscale` | Tailscale addresses (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) |
| `private` | LAN and Docker networks (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`) |
| `loopback` | The same machine (`127.0.0.0/8`, `::1`) |

Pick the setup that matches yours:

**Cloudflare proxy (orange cloud) straight to NPM**

```yml
      NPM_TRUSTED_PROXIES: 'cloudflare'
      NPM_REAL_IP_HEADER: 'CF-Connecting-IP'
```

**Cloudflare Tunnel (`cloudflared`) in Docker next to NPM**

```yml
      NPM_TRUSTED_PROXIES: 'private'
      NPM_REAL_IP_HEADER: 'CF-Connecting-IP'
```

**Tailscale Serve, another reverse proxy (Traefik, Caddy, a second NPM) or a chain of them**

Use `X-Forwarded-For` and trust every hop. nginx walks the header back from the last hop and stops at the first address it doesn't trust, so the visitor can't insert a fake one.

```yml
      NPM_TRUSTED_PROXIES: 'tailscale,private,cloudflare'   # only the ones in your chain
      NPM_REAL_IP_HEADER: 'X-Forwarded-For'
```

**Raw TCP forwarding: Tailscale Funnel, a VPS forwarding ports to your home over Tailscale, HAProxy**

TCP forwarding carries no HTTP headers. The address has to travel in the [PROXY protocol](https://www.haproxy.org/download/2.8/doc/proxy-protocol.txt). With `NPM_PROXY_PROTOCOL` on, NPM listens for it on two extra ports, `8080` (HTTP) and `8443` (HTTPS). Ports 80 and 443 keep working for direct visitors and your LAN. Point the forwarder at the new ports:

```yml
    ports:
      - '8080:8080'
      - '8443:8443'
    environment:
      NPM_PROXY_PROTOCOL: 'true'
      NPM_TRUSTED_PROXIES: '100.101.102.103'   # the forwarder's address, e.g. the VPS's Tailscale IP; or 'tailscale'
```

- **Tailscale Funnel:** run `tailscale funnel --proxy-protocol=2 --tcp=443 tcp://127.0.0.1:8443`. If Tailscale runs on the same host, trust `loopback,private`.
- **nginx stream on a VPS:** `proxy_pass <home tailscale ip>:8443; proxy_protocol on;`
- **HAProxy:** `server home <ip>:8443 send-proxy-v2`

Connections without a PROXY header are refused on these ports. A PROXY header from an untrusted sender is ignored, and the sender's own address is used. In this mode, the address in the PROXY header is the visitor's, and headers such as `X-Forwarded-For` are ignored. If Cloudflare is in front of the VPS, use an HTTP reverse proxy on the VPS with the `X-Forwarded-For` setup above instead. Let's Encrypt HTTP challenges work through port 8080.

**Checking.** After the change, look at `[Client ...]` in `/data/logs/proxy-host-*_access.log`: it should show visitors' public addresses, not `100.x`, `172.x` or Cloudflare addresses. Leaving `NPM_TRUSTED_PROXIES` unset keeps the old behaviour (private ranges and the downloaded Cloudflare/CloudFront list, with `X-Real-IP`).

## Gzip per proxy host

In **Proxy Hosts**, edit the host and choose **Gzip compression** under **Details**.
**Use server default** leaves existing nginx settings alone. **Enabled** also compresses CSS, JavaScript, JSON, XML, plain text and SVG. **Disabled** stops nginx from compressing responses for this host. An upstream application can still send compressed responses.

If you already set `gzip`, `gzip_types` or `gzip_vary` in the host's Advanced configuration, keep the default or remove those directives before enabling the control.

## Certificate renewal timing

Set `NPM_RENEWAL_INTERVAL_MINUTES` (1 to 1440, default 60) and `NPM_RENEWAL_BEFORE_DAYS` (1 to 90, default 30) on the app container and recreate it. Invalid values use the defaults. Choose a check interval well inside the renewal window.

Automatic renewal waits until the final third of the certificate lifetime or the configured lead time, whichever is shorter. A six-day certificate therefore becomes eligible after four days by default. Existing failure retries still back off. **Renew now** bypasses the schedule.

## Certificate renewal alerts

Failed automatic renewals back off (1h, 2h, 4h … up to 24h between tries) so they don't hit Let's Encrypt's rate limits. To be told when a renewal fails, set a Discord or Slack incoming-webhook URL:

```yml
    environment:
      NPM_ALERT_WEBHOOK_URL: 'https://discord.com/api/webhooks/...'
```

You get a message on the first failure, then at most daily (every run once a certificate has under 7 days left), and again when it renews.

## Rate limits, IP blocking and country blocking

These apply to every proxy, redirection and 404 host. Nothing changes unless you set them.

```yml
    environment:
      # Layer 7 flood protection: requests per second per visitor IP (extra burst allowed, then 429)
      NPM_RATE_LIMIT: '20'
      NPM_RATE_LIMIT_BURST: '40'
      # Max open connections per visitor IP (slowloris-style attacks)
      NPM_CONN_LIMIT: '50'
      # Never limited or blocked (your LAN, uptime monitors)
      NPM_TRUSTED_IPS: '192.168.1.0/24'
      # Always refused (connection closed with no answer)
      NPM_BLOCKED_IPS: '203.0.113.7,198.51.100.0/24'
      # Known-bad networks from free lists, kept up to date (see below)
      NPM_BLOCKLISTS: 'spamhaus,firehol'
      # Country blocking needs a free MaxMind GeoLite2-Country database file
      NPM_GEOIP_DB: '/data/geoip/GeoLite2-Country.mmdb'
      NPM_GEOIP_BLOCK: 'CN,RU'
      # ...or allow only some countries instead (wins over NPM_GEOIP_BLOCK)
      # NPM_GEOIP_ALLOW: 'GB,US'
```

### Trust only your proxy servers

Set `NPM_TRUSTED_PROXIES: none` if clients connect directly. Nginx then uses the connection address for access lists, GeoIP and limits. Behind a reverse proxy, set a comma-separated list such as `192.0.2.10,2001:db8::/48` (or the names `cloudflare`, `tailscale`, `private`, `loopback`, see [Real visitor IP](#real-visitor-ip-cloudflare-tailscale-vps-and-other-proxies)) and set `NPM_REAL_IP_HEADER` to the header the proxy overwrites. Include every trusted hop needed for recursive lookup. All-network prefixes are rejected. Do not put proxy networks in `NPM_TRUSTED_IPS`, which exempts visitors from protection.

Leaving `NPM_TRUSTED_PROXIES` unset preserves the existing private IPv4 and generated CDN ranges. With Cloudflare, restrict origin traffic to Cloudflare and use `CF-Connecting-IP`. Check the client address in the access log before enabling limits or country filtering.

### Block Japan on selected names

Mount a current GeoLite2 Country file read-only and recreate the app container. This example applies the same block to one hostname and all subdomains of another domain.

```yaml
services:
  app:
    volumes:
      - ./GeoLite2-Country.mmdb:/geoip/country.mmdb:ro
    environment:
      NPM_GEOIP_DB: /geoip/country.mmdb
      NPM_GEOIP_BLOCK: JP
      NPM_GEOIP_HOSTS: 'shop.example.com,*.private.example.org'
```

`www.example.com` and the bare `private.example.org` remain unaffected. List every alias that needs protection. Country denials on selected names do not count towards global automatic bans. When protection is enabled, startup adds the optional include to recognized older generated HTTP host files. Look for warnings about unrecognized templates and re-save those hosts in the UI. Omitting `NPM_GEOIP_HOSTS` applies the country policy to all managed HTTP hosts. The same selector works with `NPM_GEOIP_ALLOW`. Rate limits, IP bans and the bot challenge have their own scope. Unknown countries pass through. Missing databases or modules stop startup when a country policy is configured. Remove the three GeoIP settings and recreate the container to recover.

- Private/LAN addresses and Let's Encrypt HTTP challenges are never country-blocked, so renewals keep working.
- Behind Cloudflare, set `NPM_REAL_IP_HEADER: 'CF-Connecting-IP'` first, or every visitor counts as a Cloudflare IP.
- If NPM finds a GeoIP database or you set country blocking, remove any `load_module ... ngx_http_geoip2_module.so` line you added to `root_top.conf` yourself, as NPM now loads it.
- Invalid values stop the container from starting, with a message saying which setting is wrong.
- These limit Layer 7 (HTTP) attacks. Floods that fill your internet connection have to be stopped before they reach you (e.g. Cloudflare proxy or your host's DDoS filter).

### MaxMind GeoIP databases (your own account)

NPM can download and refresh MaxMind databases with your own free MaxMind account. Sign up for GeoLite at maxmind.com, then create a license key under **Manage License Keys**. NPM saves the databases in `/data/geoip`, so they survive container updates.

```yml
    environment:
      NPM_MAXMIND_ACCOUNT_ID: '123456'
      NPM_MAXMIND_LICENSE_KEY: 'your_license_key'   # or NPM_MAXMIND_LICENSE_KEY__FILE: /run/secrets/maxmind_key
      # Optional, this is the default. Also GeoLite2-City, or GeoIP2-Country / GeoIP2-City with a paid subscription
      NPM_MAXMIND_EDITIONS: 'GeoLite2-Country,GeoLite2-ASN'
      # Optional: send X-GeoIP-Country, -City, -ASN and -ASN-Org headers to your apps
      NPM_GEOIP_HEADERS: 'true'
```

- **Downloads.** Missing databases are downloaded when the container starts. The backend then checks for updates every 12 hours. A database is downloaded only when MaxMind has a newer copy. Each download is checked against MaxMind's SHA-256 before it replaces the old file. Nginx picks up a new file within an hour without a restart.
- **License key.** The key never appears in process lists or logs. Prefer `NPM_MAXMIND_LICENSE_KEY__FILE` with a Docker secret (see [Docker File Secrets](#docker-file-secrets)).
- **Bad settings.** An invalid account ID, license key or edition name stops startup with a message saying which one is wrong.
- **Offline.** If MaxMind cannot be reached, NPM logs an error and keeps using the databases it already has.
- **Your own files.** You can skip the account and place your own `.mmdb` files in `/data/geoip`. NPM looks for these names:

  | File | Used for |
  | --- | --- |
  | `GeoIP2-Country.mmdb` / `GeoLite2-Country.mmdb` | country (a City file is used for this if there's no Country file) |
  | `GeoIP2-City.mmdb` / `GeoLite2-City.mmdb` | city, and country |
  | `GeoLite2-ASN.mmdb` | network (AS number and organisation) |

  `NPM_GEOIP_DB` still works and takes priority for the country database.

When a database is present, every proxy, redirection and 404 host access log line ends with a tag such as `[Geo JP AS2516]`. A `-` means unknown, or no database for that field. The nginx variables `$npm_country`, `$npm_city`, `$npm_asn` and `$npm_asn_org` can be used in your own custom configuration.

### Block networks (AS numbers)

With the ASN database, you can block whole hosting or ISP networks by AS number, alone or together with a country policy:

```yml
    environment:
      NPM_GEOIP_BLOCK_ASN: 'AS14061,16276'
      NPM_GEOIP_HOSTS: 'shop.example.com'   # optional, the same scope as countries
```

A request is denied when either its country or its network is blocked. The exceptions are the same as for country blocking: trusted IPs, private addresses and Let's Encrypt HTTP challenges always pass. If `NPM_GEOIP_BLOCK_ASN` is set but there is no ASN database, startup stops.

### Automatic banning (like fail2ban)

```yml
    environment:
      NPM_AUTOBAN: 'true'
      NPM_AUTOBAN_THRESHOLD: '30'     # error answers (400/401/403/404/405/429/444)...
      NPM_AUTOBAN_WINDOW: '60'        # ...within this many seconds...
      NPM_AUTOBAN_TIME: '3600'        # ...ban the IP for this long (the first time)
      NPM_AUTOBAN_MAX_TIME: '604800'  # longest ban for repeat offenders (default a week)
```

Scanners probing for `/wp-login.php`, `/.env` and the like, brute-force attempts and IPs that keep hitting the rate limit get refused (connection closed) for the ban time. `NPM_TRUSTED_IPS` are never banned.

- **Repeat offenders** get longer bans. The second ban within 30 days lasts 24 times `NPM_AUTOBAN_TIME`, and the third and later bans 168 times, up to `NPM_AUTOBAN_MAX_TIME`. With the defaults that's 1 hour, then 1 day, then 1 week. Set `NPM_AUTOBAN_MAX_TIME` to the same value as `NPM_AUTOBAN_TIME` to keep every ban the same length.
- **IPv6** visitors are limited and banned per /64 network. Every home and server connection gets at least a /64 (18 quintillion addresses), so per-address limits and bans are easy to dodge. Rate limits (`NPM_RATE_LIMIT`, `NPM_CONN_LIMIT`, `NPM_LOGIN_RATE_LIMIT`) count the whole /64 as one visitor too.
- **Bans survive restarts and upgrades.** They are saved every 10 seconds in `/data/nginx/autoban/`.
- **Every ban** is written to `/data/logs/autoban.log` with the address, length and reason, and to the nginx error log as `[npm-autoban]`.

To see or lift bans:

```bash
docker exec npm npm-protect bans                 # client, seconds left, number of bans
docker exec npm npm-protect unban 203.0.113.7    # IPv6: any address lifts its whole /64
docker exec npm npm-protect status
```

`unban` also forgets the address's ban history, so its next ban starts at the shortest length again. If you lock yourself out, add your address to `NPM_TRUSTED_IPS` as well.

### Known-bad IP blocklists

```yml
    environment:
      NPM_BLOCKLISTS: 'spamhaus,firehol'   # and/or https:// URLs of your own lists
      NPM_BLOCKLISTS_INTERVAL: '6'         # hours between downloads, 1-168 (default 6)
```

These networks are refused (connection closed) on every host, the same as `NPM_BLOCKED_IPS`, before they try anything:

| Name | List |
| --- | --- |
| `spamhaus` | [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/): networks run by spammers and cybercriminals, IPv4 and IPv6 |
| `firehol` | [FireHOL level 1](https://iplists.firehol.org/?ipset=firehol_level1): Spamhaus DROP, DShield's top attackers, Feodo botnet controllers and unrouted address space |
| `https://...` | Your own list: one IP or CIDR range per line, `#` or `;` comments |

- **Free, no account.** The backend downloads the lists shortly after start and then every `NPM_BLOCKLISTS_INTERVAL` hours. It reloads nginx only when something changed.
- **Saved copies.** Copies are kept in `/data/blocklists`, so a restart without internet still blocks. A list that fails to download keeps its last good copy.
- **Your own networks are never blocked.** Private, Docker, Tailscale (`100.64.0.0/10`), loopback, link-local and other special-use ranges are removed from every list. FireHOL level 1 lists unrouted space such as `10.0.0.0/8`, which would otherwise lock out your LAN. `NPM_TRUSTED_IPS` are never blocked either.
- **Bad settings stop startup.** An unknown list name, or a URL that isn't `https://`, stops the container with a message.
- **Checking a block.** These lists are maintained by others and occasionally include a shared hosting or VPN address. If a visitor reports being blocked, look for their address in `/data/blocklists/*.txt`, and add it to `NPM_TRUSTED_IPS` if needed.

### Block vulnerability scanners and exploit probes

```yml
    environment:
      NPM_BLOCK_SCANNERS: 'true'
      NPM_AUTOBAN: 'true'   # optional: one probe then bans the IP on every host
```

Refuses (`403`) requests that no real visitor sends:

- Secret and version-control files: `/.env`, `/.git/`, `/.aws/`, `/.ssh/`, `wp-config.php` backups, database dumps (`*.sql`, `*.sql.gz`).
- Known exploit paths: PHPUnit `eval-stdin.php`, `phpinfo.php`, router botnet URLs (`/boaform/`, `/GponForm/`, `/HNAP1`).
- Encoded path traversal (`%2e%2e`), `/etc/passwd` and Log4Shell (`${jndi:`) in the URL or user agent.
- Scanner tools that name themselves (sqlmap, Nikto, Nmap, masscan, ZGrab, Nuclei, WPScan, gobuster, ffuf, Acunetix, Nessus, Censys and others).
- The `TRACE`, `TRACK`, `DEBUG` and `CONNECT` methods.

With `NPM_AUTOBAN` on, one probe is enough for a ban, so a scanner is shut out of all your sites after its first request. This covers the "not configured" default page too, which bots reach by trying your bare IP address. `NPM_TRUSTED_IPS` and Let's Encrypt challenges are never blocked. If an app really serves one of these paths, set the app's address in `NPM_TRUSTED_IPS` or leave this off. The WAF below catches attacks inside normal-looking requests. This list stops the obvious probes cheaply, before the WAF runs.

### Brute-force protection for logins

```yml
    environment:
      NPM_LOGIN_RATE_LIMIT: '10'        # login attempts per minute per IP
      NPM_LOGIN_RATE_LIMIT_BURST: '5'   # extra attempts allowed at once (default 5)
```

Limits `POST` requests to login-like paths (`/login`, `/signin`, `/auth`, `/session`, `/token`, `/password`, `/2fa`, `/otp`, `wp-login.php`, `xmlrpc.php`, ...) much more than `NPM_RATE_LIMIT`. Extra attempts get `429`, and with `NPM_AUTOBAN` the attacker is banned after `NPM_AUTOBAN_THRESHOLD` of them. Normal page views aren't affected. The NPM admin login has its own limit in the backend. Use two-factor authentication there as well (see [Securing the Admin UI](#securing-the-admin-ui)).

### Slow attacks (Slowloris, slow POST, slow read)

```yml
    environment:
      NPM_CLIENT_TIMEOUT: '15'   # seconds, 5-300
      NPM_CONN_LIMIT: '50'
```

Drops clients that take longer than this to send their request headers or body, or that stop reading the answer. Together with `NPM_CONN_LIMIT`, one IP can't hold all of nginx's connections open. Don't set `client_header_timeout`, `client_body_timeout` or `send_timeout` in `/data/nginx/custom/http_top.conf` as well, or nginx won't start. Keep it at 15 seconds or more if visitors upload large files over slow connections.

### What nginx can't stop

- **Port scans** probe ports at the TCP level, before any HTTP request. nginx never sees the ports it doesn't listen on. NPM can do two things: it bans scanners as soon as they make an HTTP request (above), and it refuses TLS connections that don't name one of your sites, so scanners can't read your certificate names. To stop the scans themselves, firewall every port you don't use on the host or router, and publish only 80/443 (and 81 on your LAN only). A host-level tool such as CrowdSec's firewall bouncer or fail2ban can ban scanning IPs in the firewall.
- **Network floods** (UDP/SYN floods that fill your internet line) have to be stopped upstream: Cloudflare's proxy or Tunnel, your hosting provider's DDoS filter, or a VPS in front.

### Bot challenge ("checking your browser" page)

```yml
    environment:
      NPM_BOT_CHALLENGE: 'example.com,*.example.org'   # or 'all'
      NPM_BOT_CHALLENGE_DIFFICULTY: '4'                # 3-6, default 4 (about a second on a phone)
```

Visitors to those domains first get a short "Checking your browser…" page that solves a small proof-of-work in JavaScript, then a cookie that lets them through for a day. Bots and scrapers that don't run JavaScript never reach the site (similar to Anubis or Cloudflare's challenge). API clients, apps and RSS readers can't pass it either, so only list domains that people visit in a browser. Let's Encrypt challenges and `NPM_TRUSTED_IPS` skip it.

### Web application firewall (ModSecurity + OWASP Core Rule Set)

Blocks common attacks before they reach your apps: SQL injection, cross-site scripting, path traversal, remote code execution attempts and known vulnerability scanners. It uses ModSecurity v3 with the [OWASP Core Rule Set](https://coreruleset.org/) built into the image.

```yml
    environment:
      NPM_WAF: 'detect'                                  # start here, then 'block'
      NPM_WAF_PARANOIA: '1'                              # 1-4, default 1
      NPM_WAF_HOSTS: 'shop.example.com,*.example.org'    # optional, default: every host
```

- `detect` blocks nothing. It writes what would have been blocked to `/data/logs/modsecurity_audit.log`. Run it for a few days and check the log for false positives before you switch to `block`.
- `block` answers attacks with `403`. With `NPM_AUTOBAN` on, those count towards a ban, so a scanner that keeps trying gets banned.
- `NPM_WAF_PARANOIA` is the Core Rule Set paranoia level. Level 1 suits most sites. Levels 2–4 catch more but block more normal traffic, so they need exclusions for most apps.
- `NPM_WAF_HOSTS` works like `NPM_GEOIP_HOSTS`. It takes exact names or `*.example.org` for subdomains (not the bare domain), and checks each requested name, including aliases inside one host. Without it, the WAF covers every proxy, redirection and 404 host. The admin UI is never covered.
- `NPM_TRUSTED_IPS` and Let's Encrypt HTTP challenges skip the WAF.
- The audit log records the client address, the matched rules and the URL. It leaves out request headers and bodies, so cookies and passwords are not logged. It rotates at 20 MB.

**False positives.** Some apps (Nextcloud, WordPress admin, rich text editors, APIs that accept code or SQL) trip rules in normal use. Find the rule ID (`id "942100"`) in the audit log and add an exclusion:

- `/data/nginx/custom/modsecurity_before.conf` is loaded before the rule set. Use it for runtime exclusions, for example turning a rule off for one path:

  ```
  SecRule REQUEST_URI "@beginsWith /remote.php/dav/" "id:1001,phase:1,pass,nolog,ctl:ruleRemoveById=920420"
  ```

- `/data/nginx/custom/modsecurity_after.conf` is loaded after the rule set. Use it to remove or change rules everywhere:

  ```
  SecRuleRemoveById 942100
  ```

The Core Rule Set project [publishes plugins with ready-made exclusions](https://github.com/coreruleset/plugin-registry) for Nextcloud, WordPress and others. Use IDs 1–99999 for your own rules. Recreate the container after creating either file. After that, edits apply on the next nginx reload, such as saving any host.

- Requests to WAF-protected hosts are inspected in full before they reach your app, so very large uploads are buffered first. Uploads over 1 GB are passed through after the first 1 GB is inspected.
- An invalid setting, a missing module, or a rule error in your exclusion files stops nginx from starting, and the log says why. Remove `NPM_WAF` and recreate the container to recover.
- The WAF needs the `ghcr.io/nekosuneprojectsforks/nginx-full` base image, which this fork's image is built on.

## Backup and restore

Admins can download a full backup from **Settings → Backup** (or `GET /api/backup`). It's a `.tar.gz` with:

- `data/`: hosts, streams, access lists, custom configs and custom certificates
- `etc/letsencrypt/`: Let's Encrypt certificates and renewal settings
- `npm-backup/database.sqlite`: a consistent copy of the SQLite database, or `npm-backup/database.json` (every table) with MySQL/MariaDB/Postgres

The server needs temporary space for the database snapshot and compressed archive. Missing volumes or unreadable files fail the download. Avoid changes during backup because files and database rows are captured separately. Logs are left out. The file contains your private keys, so store it safely.

To restore:

1. Stop the container.
2. Extract `data/` into your `/data` volume and `etc/letsencrypt/` into your `/etc/letsencrypt` volume.
3. With SQLite, copy `npm-backup/database.sqlite` to `/data/database.sqlite`. With MySQL/MariaDB/Postgres, restore your database from your own database backup (the JSON copy is there for reference and recovery).
4. Start the container. Host configs are rebuilt from the database.
