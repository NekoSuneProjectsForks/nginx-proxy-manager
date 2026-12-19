import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import internalGeoip from "../internal/geoip.js";

const bash = process.platform === "win32" ? path.join(process.env.ProgramFiles, "Git/bin/bash.exe") : "bash";
const root = new URL("../../docker/rootfs/", import.meta.url);
const readSource = (file) => fs.readFileSync(new URL(file, root), "utf8");
// Paths as bash sees them (Git Bash on Windows uses /c/... and PATH can't hold "C:")
const toBash = (p) => p.replaceAll("\\", "/").replace(/^([A-Za-z]):/, (_, drive) => `/${drive.toLowerCase()}`);
const MMDB = "fake database\xab\xcd\xefMaxMind.com metadata";

function tempDir(t, prefix) {
	const dir = fs.mkdtempSync(path.join(tmpdir(), prefix));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	return dir;
}

// Runs 44-geoip.sh in a disposable tree with a stub updater that exits with `updateStatus`
function prepare(t, env = {}, { files = [], updateStatus = 0, geoipModule = true } = {}) {
	const cwd = tempDir(t, "npm-geoip-");
	const source = readSource("etc/s6-overlay/s6-rc.d/prepare/44-geoip.sh")
		.replaceAll("/usr/bin/npm-geoip-update", "./npm-geoip-update")
		.replaceAll("/etc/nginx/", "./")
		.replaceAll("/usr/lib/nginx/", "./")
		.replaceAll("/data/", "./data/");
	for (const dir of ["conf.d/include", "modules", "data/geoip"])
		fs.mkdirSync(path.join(cwd, dir), { recursive: true });
	if (geoipModule) {
		fs.writeFileSync(path.join(cwd, "modules/ngx_http_geoip2_module.so"), "");
		fs.writeFileSync(path.join(cwd, "modules/ngx_http_geoip2_module.conf"), "");
	}
	for (const file of files) fs.writeFileSync(path.join(cwd, "data/geoip", file), MMDB);
	fs.writeFileSync(
		path.join(cwd, "npm-geoip-update"),
		`#!/bin/bash\necho "$@" >> ./updater-calls\nexit ${updateStatus}\n`,
	);
	fs.chmodSync(path.join(cwd, "npm-geoip-update"), 0o755);
	const out = execFileSync(bash, ["-s"], {
		cwd,
		env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env },
		input: `
			set -e
			log_info() { :; }
			log_error() { echo "ERROR $*"; }
			log_fatal() { echo "FATAL $*"; exit 1; }
			is_true() { [ "$1" = true ] && echo 1 || echo 0; }
			${source}
			echo "NPM_GEOIP_DB=\${NPM_GEOIP_DB:-} GEOIP_ASN_DB=\${GEOIP_ASN_DB:-}"
		`,
	}).toString();
	const read = (file) => {
		const full = path.join(cwd, file);
		return fs.existsSync(full) ? fs.readFileSync(full, "utf8") : null;
	};
	return {
		cwd,
		out,
		http: read("conf.d/include/geoip-http.conf"),
		headers: read("conf.d/include/geoip-headers.conf"),
		calls: read("updater-calls"),
	};
}

test("without databases the log tag is still defined, and nothing is downloaded", (t) => {
	const { http, headers, calls } = prepare(t);
	assert.ok(http.includes('map $host $npm_geo_tag {\n\tdefault "- -";\n}'));
	assert.ok(!http.includes("geoip2"));
	assert.equal(headers, null);
	assert.equal(calls, null);
});

test("downloaded country and ASN databases tag requests and feed the blocking rules", (t) => {
	const { http, out, calls } = prepare(
		t,
		{ NPM_MAXMIND_ACCOUNT_ID: "123456", NPM_MAXMIND_LICENSE_KEY: "abc_DEF123_mmk" },
		{ files: ["GeoLite2-Country.mmdb", "GeoLite2-ASN.mmdb"] },
	);
	assert.equal(calls.trim(), "--if-missing");
	assert.ok(
		http.includes(
			"geoip2 ./data/geoip/GeoLite2-Country.mmdb {\n\tauto_reload 60m;\n\t$npm_country country iso_code;\n}",
		),
	);
	assert.ok(
		http.includes(
			"geoip2 ./data/geoip/GeoLite2-ASN.mmdb {\n\tauto_reload 60m;\n\t$npm_asn autonomous_system_number;\n\t$npm_asn_org autonomous_system_organization;\n}",
		),
	);
	assert.ok(http.includes('map $host $npm_geo_tag {\n\tdefault "$npm_geo_cc $npm_geo_as";\n}'));
	assert.ok(http.includes('map $npm_asn $npm_geo_as {\n\t"" "-";\n\tdefault AS$npm_asn;\n}'));
	// Handed on to 47-protection.sh
	assert.ok(
		out.includes("NPM_GEOIP_DB=./data/geoip/GeoLite2-Country.mmdb GEOIP_ASN_DB=./data/geoip/GeoLite2-ASN.mmdb"),
	);
	assert.ok(!http.includes("abc_DEF123_mmk"));
});

test("a city database alone provides country and city from one geoip2 block", (t) => {
	const { http } = prepare(t, {}, { files: ["GeoLite2-City.mmdb"] });
	assert.equal(http.match(/geoip2 /g).length, 1);
	assert.ok(
		http.includes(
			"geoip2 ./data/geoip/GeoLite2-City.mmdb {\n\tauto_reload 60m;\n\t$npm_country country iso_code;\n\t$npm_city city names en;\n}",
		),
	);
});

test("your own NPM_GEOIP_DB file wins over /data/geoip", (t) => {
	const own = path.join(tempDir(t, "npm-own-"), "mine.mmdb");
	fs.writeFileSync(own, MMDB);
	const { http } = prepare(t, { NPM_GEOIP_DB: toBash(own) }, { files: ["GeoLite2-Country.mmdb"] });
	assert.ok(http.includes(`geoip2 ${toBash(own)} {`));
	assert.ok(!http.includes("GeoLite2-Country.mmdb"));
});

test("X-GeoIP headers are only generated on request and for the data that exists", (t) => {
	const off = prepare(t, {}, { files: ["GeoLite2-Country.mmdb"] });
	assert.equal(off.headers, null);
	const on = prepare(t, { NPM_GEOIP_HEADERS: "true" }, { files: ["GeoLite2-Country.mmdb", "GeoLite2-ASN.mmdb"] });
	assert.equal(
		on.headers.split("\n").slice(1).join("\n"),
		"proxy_set_header X-GeoIP-Country $npm_country;\nproxy_set_header X-GeoIP-ASN $npm_asn;\nproxy_set_header X-GeoIP-ASN-Org $npm_asn_org;\n",
	);
	const none = prepare(t, { NPM_GEOIP_HEADERS: "true" });
	assert.equal(none.headers, null);
	assert.ok(none.out.includes("ERROR NPM_GEOIP_HEADERS"));
});

test("bad MaxMind settings stop startup, a failed download doesn't", (t) => {
	const creds = { NPM_MAXMIND_ACCOUNT_ID: "1", NPM_MAXMIND_LICENSE_KEY: "key_123" };
	assert.throws(() => prepare(t, creds, { updateStatus: 2 }));
	const offline = prepare(t, creds, { updateStatus: 1, files: ["GeoLite2-Country.mmdb"] });
	assert.ok(offline.out.includes("ERROR MaxMind download failed"));
	assert.ok(offline.http.includes("$npm_country country iso_code"));
	assert.throws(() => prepare(t, { NPM_GEOIP_DB: "relative/path.mmdb" }));
});

test("a missing GeoIP2 module disables tagging instead of breaking nginx", (t) => {
	const { http, out } = prepare(t, {}, { files: ["GeoLite2-Country.mmdb"], geoipModule: false });
	assert.ok(out.includes("ERROR GeoIP databases found"));
	assert.ok(!http.includes("geoip2"));
	assert.ok(http.includes('default "- -";'));
});

// npm-geoip-update against a fake curl that serves a MaxMind-style archive
function updater(t, env = {}, { lastModified = "Tue, 01 Dec 2026 00:00:00 GMT", corrupt = false } = {}) {
	const dir = tempDir(t, "npm-geoip-update-");
	const bin = path.join(dir, "bin");
	const geoip = path.join(dir, "geoip");
	const fixtures = path.join(dir, "fixtures");
	fs.mkdirSync(bin);
	fs.mkdirSync(path.join(fixtures, "src"), { recursive: true });
	for (const edition of ["GeoLite2-Country", "GeoLite2-ASN", "GeoLite2-City"]) {
		const folder = path.join(fixtures, "src", `${edition}_20261201`);
		fs.mkdirSync(folder);
		fs.writeFileSync(path.join(folder, `${edition}.mmdb`), corrupt ? "not a database" : `${MMDB} ${edition}`);
		fs.writeFileSync(path.join(folder, "LICENSE.txt"), "license");
	}
	// Fake curl: logs its arguments, answers HEAD with Last-Modified, serves archives and checksums
	fs.writeFileSync(
		path.join(bin, "curl"),
		`#!/bin/bash
echo "$*" >> "${toBash(dir)}/curl-args"
out="" url="" config="" head=0
while [ $# -gt 0 ]; do
	case "$1" in
		-o) out="$2"; shift ;;
		-K) config="$2"; shift ;;
		-*I*) head=1 ;;
		--max-time|--retry) shift ;;
		-*) ;;
		*) url="$1" ;;
	esac
	shift
done
cat "$config" >> "${toBash(dir)}/curl-config"
edition="\${url#*/databases/}"; edition="\${edition%%/*}"
if [ "$head" = 1 ]; then printf 'HTTP/1.1 200 OK\\r\\nLast-Modified: ${lastModified}\\r\\n\\r\\n'; exit 0; fi
archive="${toBash(fixtures)}/\${edition}.tar.gz"
[ -f "$archive" ] || tar -czf "$archive" -C "${toBash(fixtures)}/src" "\${edition}_20261201"
case "$url" in
	*.sha256) echo "$(sha256sum "$archive" | cut -d' ' -f1)  \${edition}_20261201.tar.gz" > "$out" ;;
	*) cp "$archive" "$out" ;;
esac
`,
	);
	// Git Bash has no flock; the locking itself is util-linux's
	fs.writeFileSync(path.join(bin, "flock"), "#!/bin/bash\nexit 0\n");
	for (const file of ["curl", "flock"]) fs.chmodSync(path.join(bin, file), 0o755);
	const script = readSource("usr/bin/npm-geoip-update");
	const run = (args = []) => {
		try {
			// The fake bin directory goes first, so the script finds the fake curl and flock
			const stdout = execFileSync(bash, ["-c", `PATH="${toBash(bin)}:$PATH"; bash -s -- "$@"`, "x", ...args], {
				env: {
					PATH: process.env.PATH,
					SystemRoot: process.env.SystemRoot,
					NPM_GEOIP_DIR: toBash(geoip),
					...env,
				},
				input: script,
				stdio: ["pipe", "pipe", "pipe"],
			}).toString();
			return { status: 0, stdout };
		} catch (err) {
			return { status: err.status, stdout: `${err.stdout}`, stderr: `${err.stderr}` };
		}
	};
	const read = (file) => {
		const full = path.join(dir, file);
		return fs.existsSync(full) ? fs.readFileSync(full, "utf8") : "";
	};
	return { run, read, geoip };
}

const ACCOUNT = { NPM_MAXMIND_ACCOUNT_ID: "123456", NPM_MAXMIND_LICENSE_KEY: "Secret_Key_123_mmk" };

test("updater downloads, verifies and installs each edition, keeping the key off the command line", (t) => {
	const { run, read, geoip } = updater(t, ACCOUNT);
	const result = run();
	assert.equal(result.status, 0, result.stderr);
	for (const edition of ["GeoLite2-Country", "GeoLite2-ASN"]) {
		assert.ok(fs.readFileSync(path.join(geoip, `${edition}.mmdb`), "utf8").endsWith(edition));
	}
	assert.equal(fs.existsSync(path.join(geoip, "GeoLite2-City.mmdb")), false);
	assert.ok(read("curl-args").includes("/geoip/databases/GeoLite2-Country/download?suffix=tar.gz"));
	assert.ok(!read("curl-args").includes("Secret_Key_123_mmk"));
	assert.ok(!result.stdout.includes("Secret_Key_123_mmk"));
	assert.ok(read("curl-config").includes('user = "123456:Secret_Key_123_mmk"'));
});

test("updater skips unchanged databases and --if-missing skips present ones", (t) => {
	const { run, read } = updater(t, { ...ACCOUNT, NPM_MAXMIND_EDITIONS: "GeoLite2-City" });
	assert.equal(run().status, 0);
	const downloads = () =>
		read("curl-args")
			.split("\n")
			.filter((line) => line.includes(" -o ")).length;
	assert.equal(downloads(), 2); // archive + checksum
	const again = run();
	assert.ok(again.stdout.includes("GeoLite2-City: up to date"));
	assert.equal(downloads(), 2);
	assert.ok(run(["--if-missing"]).stdout.includes("GeoLite2-City: present"));
});

test("updater refuses broken archives and bad settings without touching current files", (t) => {
	const broken = updater(t, ACCOUNT, { corrupt: true });
	const result = broken.run();
	assert.equal(result.status, 1);
	assert.ok(result.stderr.includes("no valid GeoLite2-Country.mmdb"));
	assert.equal(fs.existsSync(path.join(broken.geoip, "GeoLite2-Country.mmdb")), false);

	for (const env of [
		{ ...ACCOUNT, NPM_MAXMIND_ACCOUNT_ID: "abc" },
		{ ...ACCOUNT, NPM_MAXMIND_LICENSE_KEY: "bad key!" },
		{ NPM_MAXMIND_ACCOUNT_ID: "123456" },
		{ ...ACCOUNT, NPM_MAXMIND_EDITIONS: "GeoLite2-Country,Other-DB" },
	]) {
		assert.equal(updater(t, env).run().status, 2, JSON.stringify(env));
	}
	assert.equal(updater(t, {}).run().status, 0);
});

test("updater reads the license key from a Docker secret file", (t) => {
	const secret = path.join(tempDir(t, "npm-secret-"), "maxmind_key");
	fs.writeFileSync(secret, "Secret_Key_123_mmk\n");
	const { run, read } = updater(t, {
		NPM_MAXMIND_ACCOUNT_ID: "123456",
		NPM_MAXMIND_LICENSE_KEY__FILE: toBash(secret),
	});
	assert.equal(run().status, 0);
	assert.ok(read("curl-config").includes('user = "123456:Secret_Key_123_mmk"'));
});

test("backend timer only starts with a MaxMind account and reports failures", async (t) => {
	assert.equal(internalGeoip.isConfigured({}), false);
	assert.equal(internalGeoip.isConfigured({ NPM_MAXMIND_ACCOUNT_ID: "1" }), true);
	assert.equal(internalGeoip.isConfigured({ NPM_MAXMIND_LICENSE_KEY__FILE: "/run/secrets/key" }), true);
	const missing = path.join(tempDir(t, "npm-timer-"), "no-such-script");
	assert.equal(await internalGeoip.update(missing), false);
	assert.equal(internalGeoip.running, false);
});
