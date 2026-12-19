import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

function generate(t, env, { modsecurity = true, baseLoader = true, custom = {}, files = {} } = {}) {
	const cwd = fs.mkdtempSync(path.join(tmpdir(), "npm-geo-"));
	t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
	const script = new URL("../../docker/rootfs/etc/s6-overlay/s6-rc.d/prepare/47-protection.sh", import.meta.url);
	const source = fs
		.readFileSync(script, "utf8")
		.replaceAll("/etc/nginx/", "./")
		.replaceAll("/usr/lib/nginx/", "./")
		.replaceAll("/data/", "./data/")
		.replaceAll("/app/lib/blocklists.js", new URL("../lib/blocklists.js", import.meta.url).href);
	// What the nginx-full base image provides for the WAF
	if (modsecurity) {
		fs.mkdirSync(path.join(cwd, "modsec/crs/rules"), { recursive: true });
		fs.mkdirSync(path.join(cwd, "modules"), { recursive: true });
		fs.writeFileSync(path.join(cwd, "modsec/modsecurity.conf"), "");
		fs.writeFileSync(path.join(cwd, "modules/ngx_http_modsecurity_module.so"), "");
		if (baseLoader) fs.writeFileSync(path.join(cwd, "modules/ngx_http_modsecurity_module.conf"), "");
	}
	fs.mkdirSync(path.join(cwd, "data/logs"), { recursive: true });
	fs.mkdirSync(path.join(cwd, "data/nginx/custom"), { recursive: true });
	for (const [name, content] of Object.entries(custom)) {
		fs.writeFileSync(path.join(cwd, "data/nginx/custom", name), content);
	}
	for (const [name, content] of Object.entries(files)) {
		fs.mkdirSync(path.dirname(path.join(cwd, name)), { recursive: true });
		fs.writeFileSync(path.join(cwd, name), content);
	}
	// Run the prepare script in a disposable tree. Only its generated config is under test.
	const bash = process.platform === "win32" ? path.join(process.env.ProgramFiles, "Git/bin/bash.exe") : "bash";
	execFileSync(bash, ["-s"], {
		cwd,
		env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env },
		input: `
			set -e
			log_info() { :; }
			log_fatal() { exit 1; }
			is_true() { case "\${1,,}" in 1|true|yes|on) echo 1 ;; *) echo 0 ;; esac; }
			mkdir -p modules conf.d/include lua
			touch modules/ngx_http_geoip2_module.{so,conf}
			touch country.mmdb
			NPM_GEOIP_DB="$PWD/country.mmdb"
			PUID="$(id -u)"
			PGID="$(id -g)"

			${source}
		`,
	});
	return cwd;
}

test("generated GeoIP rules exempt only HTTP-01 token paths and reuse the base loader", (t) => {
	const cwd = generate(t, { NPM_GEOIP_ALLOW: "GB" });
	const config = fs.readFileSync(path.join(cwd, "conf.d/include/protection-http.conf"), "utf8");
	const pattern = config.match(/map \$uri \$npm_acme \{\s+~(\S+) 1;/)[1];
	const acme = new RegExp(pattern);
	assert.ok(acme.test("/.well-known/acme-challenge/real_token-12"));
	assert.ok(!acme.test("/.well-known/acme-challenge/other/path"));
	assert.ok(!acme.test("/.well-known/mta-sts.txt"));
	assert.ok(config.includes('map "$npm_country_blocked:$npm_trusted:$npm_acme" $npm_geo_blocked'));
	assert.ok(config.includes('"1:0:0" 1;'));
	assert.equal(fs.existsSync(path.join(cwd, "modules/npm-geoip2.conf")), false);
});

test("GeoIP can block Japan on just the named host and wildcard subdomains", (t) => {
	const cwd = generate(t, {
		NPM_GEOIP_BLOCK: "jp",
		NPM_GEOIP_HOSTS: "App.Example.com, *.other.example",
		NPM_RATE_LIMIT: "12",
		NPM_CONN_LIMIT: "30",
	});
	const config = fs.readFileSync(path.join(cwd, "conf.d/include/protection-http.conf"), "utf8");
	const server = fs.readFileSync(path.join(cwd, "conf.d/include/protection-server.conf"), "utf8");
	assert.ok(
		config.includes(
			"map $host $npm_geo_scope {\n\thostnames;\n\tdefault 0;\n\tapp.example.com 1;\n\t*.other.example 1;",
		),
	);
	assert.ok(config.includes("JP 1;"));
	assert.ok(config.includes('map "$npm_geo_scope:$npm_geo_blocked" $npm_geo_denied'));
	assert.ok(server.includes("if ($npm_geo_denied)"));
	assert.ok(server.includes("limit_req_status 429;"));
	assert.ok(server.includes("limit_conn npm_conn 30;"));
});

test("invalid scoped policies stop startup before a partial policy can be used", (t) => {
	for (const name of [
		"*",
		"app.example.com;",
		"a..example",
		"foo.example.com,",
		"foo.example.com\napp.example.com",
	]) {
		assert.throws(() => generate(t, { NPM_GEOIP_BLOCK: "JP", NPM_GEOIP_HOSTS: name }));
	}
	assert.throws(() => generate(t, { NPM_GEOIP_HOSTS: "only.example" }));
	assert.throws(() => generate(t, { NPM_GEOIP_BLOCK: "JP,INVALID" }));
});

test("networks (AS numbers) can be blocked alone or together with countries, on selected names", (t) => {
	const asnDb = path.join(fs.mkdtempSync(path.join(tmpdir(), "npm-asn-")), "GeoLite2-ASN.mmdb");
	t.after(() => fs.rmSync(path.dirname(asnDb), { recursive: true, force: true }));
	fs.writeFileSync(asnDb, "");
	const GEOIP_ASN_DB = asnDb.replaceAll("\\", "/").replace(/^([A-Za-z]):/, (_, d) => `/${d.toLowerCase()}`);

	const alone = generate(t, { GEOIP_ASN_DB, NPM_GEOIP_BLOCK_ASN: "AS1221, 14061" });
	const http = fs.readFileSync(path.join(alone, "conf.d/include/protection-http.conf"), "utf8");
	assert.ok(http.includes("map $npm_asn $npm_asn_blocked {\n\tdefault 0;\n\t1221 1;\n\t14061 1;\n}"));
	assert.ok(http.includes('map "$npm_asn_blocked:$npm_trusted:$npm_acme" $npm_geo_blocked'));
	assert.ok(!http.includes("$npm_country"));

	const both = generate(t, {
		GEOIP_ASN_DB,
		NPM_GEOIP_BLOCK: "JP",
		NPM_GEOIP_BLOCK_ASN: "1221",
		NPM_GEOIP_HOSTS: "shop.example.com",
	});
	const config = fs.readFileSync(path.join(both, "conf.d/include/protection-http.conf"), "utf8");
	const server = fs.readFileSync(path.join(both, "conf.d/include/protection-server.conf"), "utf8");
	assert.ok(config.includes('map "$npm_country_blocked$npm_asn_blocked" $npm_geo_hit {\n\t"00" 0;\n\tdefault 1;\n}'));
	assert.ok(config.includes('map "$npm_geo_hit:$npm_trusted:$npm_acme" $npm_geo_blocked'));
	assert.ok(server.includes("if ($npm_geo_denied)"));

	assert.throws(() => generate(t, { NPM_GEOIP_BLOCK_ASN: "1221" }), "needs the ASN database");
	assert.throws(() => generate(t, { GEOIP_ASN_DB, NPM_GEOIP_BLOCK_ASN: "AS12a" }));
	assert.throws(() => generate(t, { GEOIP_ASN_DB, NPM_GEOIP_BLOCK_ASN: "0" }));
	assert.throws(() => generate(t, { GEOIP_ASN_DB, NPM_GEOIP_BLOCK_ASN: "1221," }));
});

function readWaf(cwd) {
	const read = (file) => fs.readFileSync(path.join(cwd, file), "utf8");
	return {
		http: read("conf.d/include/protection-http.conf"),
		server: read("conf.d/include/protection-server.conf"),
		rules: read("modsec/npm-waf.conf"),
	};
}

test("WAF blocks on every managed host by default, except trusted IPs and ACME tokens", (t) => {
	const cwd = generate(t, { NPM_WAF: "Block" });
	const { http, server, rules } = readWaf(cwd);
	assert.ok(http.includes('map "$npm_trusted:$npm_acme" $npm_waf_scope {\n\t"0:0" 1;\n\tdefault 0;\n}'));
	// Rules load once at http level; each host only switches the engine on
	assert.ok(http.includes("modsecurity_rules_file ./modsec/npm-waf.conf;"));
	assert.ok(http.includes('modsecurity_transaction_id "npm$npm_waf_scope-$request_id";'));
	assert.ok(!server.includes("modsecurity_rules"));
	assert.ok(server.includes("modsecurity on;"));
	assert.ok(rules.includes("SecRuleEngine On\n"));
	assert.ok(rules.includes("setvar:tx.blocking_paranoia_level=1"));
	assert.ok(rules.includes("SecAuditLog ./data/logs/modsecurity_audit.log"));
	assert.ok(rules.includes("SecAuditLogParts AHZ\n"));
	assert.ok(fs.existsSync(path.join(cwd, "data/logs/modsecurity_audit.log")));
	// The scope rule runs before the Core Rule Set, and the rule set loads after its setup file
	const scope = rules.indexOf('SecRule UNIQUE_ID "@beginsWith npm0-"');
	const setup = rules.indexOf("Include ./modsec/crs/crs-setup.conf");
	const crs = rules.indexOf("Include ./modsec/crs/rules/*.conf");
	assert.ok(scope > 0 && scope < setup && setup < crs);
	assert.ok(rules.slice(scope).startsWith('SecRule UNIQUE_ID "@beginsWith npm0-" "id:77001,phase:1,'));
	assert.ok(rules.includes("ctl:ruleEngine=Off"));
	// The base image already loads the module
	assert.equal(fs.existsSync(path.join(cwd, "modules/npm-modsecurity.conf")), false);
});

test("WAF detect mode, paranoia and host scope come from nginx's own host match", (t) => {
	const cwd = generate(t, {
		NPM_WAF: "detect",
		NPM_WAF_PARANOIA: "3",
		NPM_WAF_HOSTS: "Shop.Example.com, *.private.example.org",
	});
	const { http, rules } = readWaf(cwd);
	assert.ok(rules.includes("SecRuleEngine DetectionOnly\n"));
	assert.ok(rules.includes("setvar:tx.blocking_paranoia_level=3"));
	assert.ok(
		http.includes(
			"map $host $npm_waf_host {\n\thostnames;\n\tdefault 0;\n\tshop.example.com 1;\n\t*.private.example.org 1;\n}",
		),
	);
	assert.ok(
		http.includes('map "$npm_waf_host:$npm_trusted:$npm_acme" $npm_waf_scope {\n\t"1:0:0" 1;\n\tdefault 0;\n}'),
	);
	// Client-supplied headers never decide the scope
	assert.ok(!/REQUEST_HEADERS|SERVER_NAME/.test(rules));
});

test("WAF includes custom exclusion files around the Core Rule Set", (t) => {
	const cwd = generate(
		t,
		{ NPM_WAF: "block" },
		{ custom: { "modsecurity_before.conf": "# before", "modsecurity_after.conf": "# after" } },
	);
	const { rules } = readWaf(cwd);
	const before = rules.indexOf("Include ./data/nginx/custom/modsecurity_before.conf");
	const crs = rules.indexOf("Include ./modsec/crs/rules/*.conf");
	const after = rules.indexOf("Include ./data/nginx/custom/modsecurity_after.conf");
	assert.ok(before > 0 && before < crs && crs < after);
});

test("WAF loads the module itself when the base image has no loader for it", (t) => {
	const cwd = generate(t, { NPM_WAF: "block" }, { baseLoader: false });
	assert.equal(
		fs.readFileSync(path.join(cwd, "modules/npm-modsecurity.conf"), "utf8"),
		"load_module ./modules/ngx_http_modsecurity_module.so;\n",
	);
});

test("invalid WAF settings or a base image without ModSecurity stop startup", (t) => {
	assert.throws(() => generate(t, { NPM_WAF: "yes" }));
	assert.throws(() => generate(t, { NPM_WAF: "block", NPM_WAF_PARANOIA: "5" }));
	assert.throws(() => generate(t, { NPM_WAF: "block", NPM_WAF_PARANOIA: "0" }));
	assert.throws(() => generate(t, { NPM_WAF_PARANOIA: "2" }));
	assert.throws(() => generate(t, { NPM_WAF_HOSTS: "shop.example.com" }));
	assert.throws(() => generate(t, { NPM_WAF: "block", NPM_WAF_HOSTS: "*" }));
	assert.throws(() => generate(t, { NPM_WAF: "block", NPM_WAF_HOSTS: "shop.example.com;" }));
	assert.throws(() => generate(t, { NPM_WAF: "block", NPM_WAF_HOSTS: "a.example.com," }));
	assert.throws(() => generate(t, { NPM_WAF: "block" }, { modsecurity: false }));
	// "off" is the same as not setting it
	assert.doesNotThrow(() => generate(t, { NPM_WAF: "off" }));
});

test("upgrade enables protection once on existing generated HTTP hosts only", (t) => {
	const cwd = fs.mkdtempSync(path.join(tmpdir(), "npm-upgrade-"));
	t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
	const script = new URL("../../docker/rootfs/etc/s6-overlay/s6-rc.d/prepare/48-host-protection.sh", import.meta.url);
	const source = fs
		.readFileSync(script, "utf8")
		.replaceAll("/data/nginx/", "./")
		.replaceAll("[ -s /etc/nginx/conf.d/include/protection-server.conf ]", "[ -s ./active ]")
		.replaceAll("[ -s /etc/nginx/conf.d/include/proxy-protocol-http.conf ]", "[ -s ./pp ]");
	fs.writeFileSync(path.join(cwd, "upgrade.sh"), source);
	const original = "# -----------\n# example.com\nserver {\n  listen 80;\n}\n";
	for (const folder of ["proxy_host", "dead_host", "redirection_host", "stream", "custom"]) {
		fs.mkdirSync(path.join(cwd, folder));
		fs.writeFileSync(path.join(cwd, folder, "1.conf"), original);
	}
	const bash = process.platform === "win32" ? path.join(process.env.ProgramFiles, "Git/bin/bash.exe") : "bash";
	const run = () => execFileSync(bash, ["-s"], { cwd, input: "set -e\nlog_info() { :; }\n. ./upgrade.sh\n" });
	const read = (folder) => fs.readFileSync(path.join(cwd, folder, "1.conf"), "utf8");
	run();
	assert.equal(read("proxy_host"), original);
	fs.writeFileSync(path.join(cwd, "active"), "on");
	run();
	run();
	for (const folder of ["proxy_host", "dead_host", "redirection_host"]) {
		assert.equal(
			read(folder),
			original.replace("server {", "server {\n  include /etc/nginx/conf.d/include/protection-server[.]conf;"),
		);
	}
	for (const folder of ["stream", "custom"]) assert.equal(read(folder), original);
});

// Regexes of one generated `map ... $name { ... }` block, as JavaScript regexes
function mapRegexes(config, name) {
	const block = config.match(new RegExp(`map [^\\n]* \\$${name} \\{\\n([\\s\\S]*?)\\n\\}`))[1];
	return [...block.matchAll(/^\t"?~(\*?)(.*?)"? 1;$/gm)].map(([, ci, re]) => new RegExp(re, ci ? "i" : ""));
}

test("scanner blocking refuses exploit probes and scanner tools, never normal requests", (t) => {
	const cwd = generate(t, { NPM_BLOCK_SCANNERS: "true", NPM_AUTOBAN: "true" });
	const http = fs.readFileSync(path.join(cwd, "conf.d/include/protection-http.conf"), "utf8");
	const server = fs.readFileSync(path.join(cwd, "conf.d/include/protection-server.conf"), "utf8");
	const lua = fs.readFileSync(path.join(cwd, "lua/npm_protect_conf.lua"), "utf8");
	assert.ok(server.includes("if ($npm_scan) {\n\treturn 403;\n}"));
	// Trusted IPs and ACME tokens are never counted as probes
	assert.ok(http.includes('$npm_acme" $npm_scan {\n\t~^0+: 0;\n\t~:0:0$ 1;\n\tdefault 0;\n}'));
	assert.ok(lua.includes("scanner_ban = true,"));

	const hit = (name, value) => mapRegexes(http, name).some((re) => re.test(value));
	for (const probe of [
		"/.env",
		"/app/.env.production",
		"/.git/config",
		"/.aws/credentials",
		"/wp-config.php.bak",
		"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
		"/boaform/admin/formLogin",
		"/backup.sql.gz",
		"/etc/passwd",
		"/.DS_Store",
	]) {
		assert.ok(hit("npm_probe_path", probe), probe);
	}
	for (const normal of [
		"/",
		"/.well-known/acme-challenge/abc",
		"/.github/workflows",
		"/environment",
		"/docs/sql-guide",
		"/wp-admin/",
		"/api/v1/users",
		"/static/app.js",
	]) {
		assert.ok(!hit("npm_probe_path", normal), normal);
	}
	assert.ok(hit("npm_probe_raw", "/static/%2e%2e/%2e%2e/etc/shadow"));
	// A literal Log4Shell payload, not a template placeholder
	assert.ok(hit("npm_probe_raw", "/?q=$" + "{jndi:ldap://x.example/a}"));
	assert.ok(hit("npm_probe_raw", "/?q=%24%7Bjndi:ldap://x"));
	assert.ok(!hit("npm_probe_raw", "/search?q=hello%20world&page=2"));
	assert.ok(hit("npm_probe_ua", "sqlmap/1.7.2#stable (https://sqlmap.org)"));
	assert.ok(hit("npm_probe_ua", "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"));
	assert.ok(hit("npm_probe_ua", "Mozilla/5.0 zgrab/0.x"));
	assert.ok(
		!hit("npm_probe_ua", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"),
	);
	assert.ok(!hit("npm_probe_ua", "curl/8.5.0"));
	assert.ok(http.includes("map $request_method $npm_probe_method {\n\tdefault 0;\n\tTRACE 1;"));

	// Without autoban, probes are refused but nobody is banned
	const noBan = generate(t, { NPM_BLOCK_SCANNERS: "true" });
	assert.ok(!fs.existsSync(path.join(noBan, "lua/npm_protect_conf.lua")));
	assert.ok(fs.readFileSync(path.join(noBan, "conf.d/include/protection-server.conf"), "utf8").includes("$npm_scan"));
});

test("login attempts get their own lower rate limit, sharing one 429 status with the main limit", (t) => {
	const cwd = generate(t, { NPM_RATE_LIMIT: "20", NPM_LOGIN_RATE_LIMIT: "10", NPM_LOGIN_RATE_LIMIT_BURST: "3" });
	const http = fs.readFileSync(path.join(cwd, "conf.d/include/protection-http.conf"), "utf8");
	const server = fs.readFileSync(path.join(cwd, "conf.d/include/protection-server.conf"), "utf8");
	assert.ok(http.includes("limit_req_zone $npm_login_key zone=npm_login:10m rate=10r/m;"));
	assert.ok(server.includes("limit_req zone=npm_req burst=40 nodelay;\nlimit_req zone=npm_login burst=3 nodelay;"));
	assert.equal(server.match(/limit_req_status/g).length, 1);
	const login = mapRegexes(http, "npm_login_path");
	const isLogin = (line) => login.some((re) => re.test(line));
	for (const line of [
		"POST:/login",
		"POST:/wp-login.php",
		"POST:/api/tokens",
		"POST:/user/sign-in",
		"POST:/xmlrpc.php",
	]) {
		assert.ok(isLogin(line), line);
	}
	for (const line of ["GET:/login", "POST:/api/comments", "POST:/upload"]) assert.ok(!isLogin(line), line);

	const alone = generate(t, { NPM_LOGIN_RATE_LIMIT: "5" });
	const aloneServer = fs.readFileSync(path.join(alone, "conf.d/include/protection-server.conf"), "utf8");
	assert.ok(aloneServer.includes("limit_req zone=npm_login burst=5 nodelay;\nlimit_req_status 429;"));
	assert.throws(() => generate(t, { NPM_LOGIN_RATE_LIMIT: "0" }));
	assert.throws(() => generate(t, { NPM_LOGIN_RATE_LIMIT: "5", NPM_LOGIN_RATE_LIMIT_BURST: "x" }));
});

test("slow client timeouts are set at http level and bounded", (t) => {
	const cwd = generate(t, { NPM_CLIENT_TIMEOUT: "15" });
	const http = fs.readFileSync(path.join(cwd, "conf.d/include/protection-http.conf"), "utf8");
	assert.ok(
		http.includes(
			"client_header_timeout 15s;\nclient_body_timeout 15s;\nsend_timeout 15s;\nreset_timedout_connection on;\n",
		),
	);
	for (const value of ["2", "301", "abc"]) assert.throws(() => generate(t, { NPM_CLIENT_TIMEOUT: value }), value);
});

test("upgrade adds the PROXY protocol listeners to existing hosts, HTTPS only where there is a certificate", (t) => {
	const cwd = fs.mkdtempSync(path.join(tmpdir(), "npm-upgrade-pp-"));
	t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
	const script = new URL("../../docker/rootfs/etc/s6-overlay/s6-rc.d/prepare/48-host-protection.sh", import.meta.url);
	const source = fs
		.readFileSync(script, "utf8")
		.replaceAll("/data/nginx/", "./")
		.replaceAll("[ -s /etc/nginx/conf.d/include/protection-server.conf ]", "[ -s ./active ]")
		.replaceAll("[ -s /etc/nginx/conf.d/include/proxy-protocol-http.conf ]", "[ -s ./pp ]");
	fs.writeFileSync(path.join(cwd, "upgrade.sh"), source);
	fs.writeFileSync(path.join(cwd, "pp"), "on");
	const ssl =
		"# ---\n# a.example.com\nserver {\n  listen 80;\n  listen [::]:80;\n  listen 443 ssl;\n  #listen [::]:443;\n  server_name a;\n}\n";
	const plain = "# ---\n# b.example.com\nserver {\n  listen 80;\n  #listen [::]:80;\n  server_name b;\n}\n";
	const odd = "# ---\nserver {\n  listen 8000;\n}\n";
	for (const folder of ["proxy_host", "dead_host", "redirection_host"]) fs.mkdirSync(path.join(cwd, folder));
	fs.writeFileSync(path.join(cwd, "proxy_host/1.conf"), ssl);
	fs.writeFileSync(path.join(cwd, "proxy_host/2.conf"), plain);
	fs.writeFileSync(path.join(cwd, "dead_host/3.conf"), odd);
	const bash = process.platform === "win32" ? path.join(process.env.ProgramFiles, "Git/bin/bash.exe") : "bash";
	const run = () =>
		execFileSync(bash, ["-s"], {
			cwd,
			input: 'set -e\nlog_info() { :; }\nlog_error() { echo "ERROR $*"; }\n. ./upgrade.sh\n',
		}).toString();
	const read = (file) => fs.readFileSync(path.join(cwd, file), "utf8");
	const out = run();
	run();
	const http = "  include /etc/nginx/conf.d/include/proxy-protocol-http[.]conf;\n";
	const https = "  include /etc/nginx/conf.d/include/proxy-protocol-https[.]conf;\n";
	assert.equal(
		read("proxy_host/1.conf"),
		ssl.replace("[::]:80;\n", `[::]:80;\n${http}`).replace("[::]:443;\n", `[::]:443;\n${https}`),
	);
	assert.equal(read("proxy_host/2.conf"), plain.replace("[::]:80;\n", `[::]:80;\n${http}`));
	assert.equal(read("dead_host/3.conf"), odd);
	assert.ok(out.includes("ERROR No port 80 listener in ./dead_host/3.conf"));
	// Protection off: the server include isn't added
	assert.ok(!read("proxy_host/1.conf").includes("protection-server"));
});

test("IPv6 clients are limited per /64, and bans are saved, logged and escalate", (t) => {
	const cwd = generate(t, { NPM_RATE_LIMIT: "10", NPM_AUTOBAN: "true", NPM_AUTOBAN_TIME: "600" });
	const http = fs.readFileSync(path.join(cwd, "conf.d/include/protection-http.conf"), "utf8");
	const lua = fs.readFileSync(path.join(cwd, "lua/npm_protect_conf.lua"), "utf8");
	// 16-byte (IPv6) binary addresses are cut to their first 8 bytes; IPv4 stays whole
	assert.ok(
		http.includes(
			'map $binary_remote_addr $npm_client_net {\n\t"~(?s)^(?<npm_net64>.{8}).{8}$" $npm_net64;\n\tdefault $binary_remote_addr;\n}',
		),
	);
	assert.ok(http.includes('map "$npm_trusted:$npm_acme" $npm_limit_key {\n\t"0:0" $npm_client_net;'));
	assert.ok(!http.includes('$binary_remote_addr;\n\tdefault ""'));
	// Shared ban store, loaded and saved by one worker, and a local-only control socket
	assert.ok(http.includes("lua_shared_dict npm_bans 10m;"));
	assert.ok(http.includes('init_worker_by_lua_block {\n\trequire("npm_protect").init_worker()\n}'));
	assert.ok(http.includes("listen unix:/run/nginx/npm-protect.sock;"));
	assert.ok(lua.includes("autoban_time = 600,\n\tautoban_max_time = 604800,"));
	assert.ok(lua.includes('ban_file = "./data/nginx/autoban/bans.tsv",'));
	assert.ok(fs.existsSync(path.join(cwd, "data/nginx/autoban/bans.tsv")));
	assert.ok(fs.existsSync(path.join(cwd, "data/logs/autoban.log")));

	const capped = generate(t, { NPM_AUTOBAN: "true", NPM_AUTOBAN_MAX_TIME: "86400" });
	assert.ok(
		fs.readFileSync(path.join(capped, "lua/npm_protect_conf.lua"), "utf8").includes("autoban_max_time = 86400,"),
	);
	assert.throws(() => generate(t, { NPM_AUTOBAN: "true", NPM_AUTOBAN_TIME: "7200", NPM_AUTOBAN_MAX_TIME: "3600" }));
	assert.throws(() => generate(t, { NPM_AUTOBAN: "true", NPM_AUTOBAN_MAX_TIME: "forever" }));
});

test("blocklists join the blocked IPs from the saved copies, and bad settings stop startup", (t) => {
	const cached = { "data/blocklists/spamhaus.txt": "# saved\n1.10.16.0/20\n2001:678:254:0:0:0:0:0/48\n" };
	const cwd = generate(t, { NPM_BLOCKLISTS: "spamhaus,firehol", NPM_BLOCKED_IPS: "203.0.113.7" }, { files: cached });
	const http = fs.readFileSync(path.join(cwd, "conf.d/include/protection-http.conf"), "utf8");
	const server = fs.readFileSync(path.join(cwd, "conf.d/include/protection-server.conf"), "utf8");
	assert.ok(
		http.includes(
			"geo $npm_blocked_raw {\n\tdefault 0;\n\t203.0.113.7 1;\n\tinclude ./conf.d/include/blocklist-geo.conf;\n}",
		),
	);
	assert.ok(server.includes("if ($npm_blocked) {\n\treturn 444;\n}"));
	// firehol isn't downloaded yet; spamhaus comes from its saved copy
	assert.equal(
		fs.readFileSync(path.join(cwd, "conf.d/include/blocklist-geo.conf"), "utf8").split("\n").slice(1).join("\n"),
		"1.10.16.0/20 1;\n2001:678:254:0:0:0:0:0/48 1;\n",
	);

	// Blocklists alone are enough, and the include file exists even before the first download
	const alone = generate(t, { NPM_BLOCKLISTS: "firehol" });
	assert.ok(
		fs.readFileSync(path.join(alone, "conf.d/include/protection-http.conf"), "utf8").includes("blocklist-geo.conf"),
	);
	assert.ok(fs.existsSync(path.join(alone, "conf.d/include/blocklist-geo.conf")));
	assert.throws(() => generate(t, { NPM_BLOCKLISTS: "abuseipdb" }));
	assert.throws(() => generate(t, { NPM_BLOCKLISTS: "http://example.org/list.txt" }));
});
