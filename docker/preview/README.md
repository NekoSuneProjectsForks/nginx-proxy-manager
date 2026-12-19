# NPM preview

Download the artifact for your Linux server architecture and extract it to an empty directory. Run these commands there with Docker Compose v2.

```sh
sha256sum -c SHA256SUMS
docker load -i npm-preview.tar.gz
docker compose up -d --wait
docker compose exec app nginx -t
```

Open http://127.0.0.1:8181 and create your administrator. For a remote server, use an SSH tunnel such as `ssh -L 8181:127.0.0.1:8181 user@server`. The HTTP and HTTPS preview ports are 8080 and 8443 on loopback. Keep the admin listener private.

This starts with dedicated Docker volumes. Do not mount a live database or live certificate directories. The password hash migration is irreversible. Stop with `docker compose down` to retain the preview volumes.

## Check country restrictions

Put your own current MaxMind GeoLite2 Country file named `GeoLite2-Country.mmdb` next to the Compose files. Choose the names you have added in Proxy Hosts. To block Japan on a single subdomain and all subdomains of another domain, run

```sh
export NPM_GEOIP_HOSTS='shop.example.com,*.private.example.org'
docker compose -f compose.yaml -f compose.geoip.yaml up -d --wait
docker compose exec app nginx -t
```

Other names and unknown locations are unaffected by the country filter. Private addresses and localhost cannot simulate a Japanese client. The CI smoke test checks this with synthetic addresses and a test database. Run `docker compose up -d --wait` without the extra file to remove filtering.

The preview assumes direct clients. Before using a CDN or reverse proxy, configure `NPM_TRUSTED_PROXIES` and `NPM_REAL_IP_HEADER` for your actual network and check the visitor address in the access logs. Adjust limits to your traffic. These HTTP limits cannot absorb a flood that saturates your connection.
