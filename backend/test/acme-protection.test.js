import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

function generate(t, env, { modsecurity = true, baseLoader = true, custom = {} } = {}) {
	const cwd = fs.mkdtempSync(path.join(tmpdir(), "npm-geo-"));
	t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
	const script = new URL("../../docker/rootfs/etc/s6-overlay/s6-rc.d/prepare/47-protection.sh", import.meta.url);
	const source = fs
		.readFileSync(script, "utf8")
		.replaceAll("/etc/nginx/", "./")
		.replaceAll("/usr/lib/nginx/", "./")
		.replaceAll("/data/", "./data/");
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
	// Run the prepare script in a disposable tree. Only its generated config is under test.
	const bash = process.platform === "win32" ? path.join(process.env.ProgramFiles, "Git/bin/bash.exe") : "bash";
	execFileSync(bash, ["-s"], {
		cwd,
		env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env },
		input: `
			set -e
			log_info() { :; }
			log_fatal() { exit 1; }
			is_true() { echo 0; }
			mkdir -p modules conf.d/include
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
		.replace("[ -s /etc/nginx/conf.d/include/protection-server.conf ]", "[ -s ./active ]");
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
