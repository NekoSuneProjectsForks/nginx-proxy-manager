import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

function generate(t, env) {
	const cwd = fs.mkdtempSync(path.join(tmpdir(), "npm-geo-"));
	t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
	const script = new URL("../../docker/rootfs/etc/s6-overlay/s6-rc.d/prepare/47-protection.sh", import.meta.url);
	const source = fs.readFileSync(script, "utf8").replaceAll("/etc/nginx/", "./").replaceAll("/usr/lib/nginx/", "./");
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
