import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import knex from "knex";
import error from "../lib/error.js";
import { up } from "../migrations/20261219120000_certificate_renewal_status.js";

test("certificate issuance, renewal and deletion with an isolated SQLite database", async (t) => {
	// Bind models to a disposable database without reading production keys or configuration.
	const db = knex({ client: "sqlite3", connection: { filename: ":memory:" }, useNullAsDefault: true });
	t.after(() => db.destroy());
	const hook = registerHooks({
		load(url, context, next) {
			if (url === new URL("../db.js", import.meta.url).href) {
				return { format: "module", shortCircuit: true, source: "export default () => undefined;" };
			}
			if (url === new URL("../models/now_helper.js", import.meta.url).href) {
				return {
					format: "module",
					shortCircuit: true,
					source: "export default () => new Date().toISOString();",
				};
			}
			return next(url, context);
		},
	});
	t.after(() => hook.deregister());
	const { default: cert } = await import("../internal/certificate.js");
	const { default: model } = await import("../models/certificate.js");
	const { default: audit } = await import("../internal/audit-log.js");
	const { default: utils } = await import("../lib/utils.js");
	model.knex(db);
	await db.schema.createTable("certificate", (table) => {
		table.increments("id");
		table.integer("is_deleted").defaultTo(0);
		for (const field of [
			"owner_user_id",
			"created_on",
			"nice_name",
			"provider",
			"domain_names",
			"meta",
			"expires_on",
			"modified_on",
		])
			table.text(field);
	});
	await up(db);
	const row = {
		id: 1,
		provider: "letsencrypt",
		domain_names: JSON.stringify(["example.org"]),
		meta: JSON.stringify({ dns_provider_credentials: "redacted" }),
		expires_on: "2026-01-01 00:00:00",
	};
	await db("certificate").insert(row);
	const access = { can: async () => ({ permission_visibility: "all" }) };
	const calls = [];
	t.mock.method(utils, "execFile", async (_, args) => {
		calls.push(args);
		return "";
	});
	const reload = t.mock.method(cert, "reloadAfterRenew", async () => true);
	const log = t.mock.method(audit, "add", async () => {});
	t.mock.method(cert, "getCertificateInfoFromFile", async () => ({ dates: { to: 2000000000 } }));
	await t.test("HTTP issuance uses webroot and only the HTTP authenticator", async (t) => {
		const run = t.mock.method(utils, "execFile", async () => "");
		await cert.requestLetsEncryptSsl({ id: 1, domain_names: ["example.org"], meta: {} }, "admin@example.org");
		const args = run.mock.calls[0].arguments[1];
		assert.equal(args[args.indexOf("--preferred-challenges") + 1], "http");
		assert.equal(args[args.indexOf("--authenticator") + 1], "webroot");
	});
	await t.test("an old schedule cannot force renewal of a fresh six-day certificate", async (t) => {
		const dir = fs.mkdtempSync(path.join(tmpdir(), "npm-leaf-"));
		t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
		t.mock.method(cert, "getLiveCertPath", () => dir);
		const { execFileSync } = await import("node:child_process");
		execFileSync(
			"openssl",
			[
				"req",
				"-x509",
				"-newkey",
				"rsa:2048",
				"-nodes",
				"-days",
				"6",
				"-subj",
				"/CN=example.org",
				"-keyout",
				path.join(dir, "key.pem"),
				"-out",
				path.join(dir, "fullchain.pem"),
			],
			{ stdio: "ignore" },
		);
		const renew = t.mock.method(cert, "renew", async () => {});
		await cert.processExpiringHosts();
		assert.equal(renew.mock.callCount(), 0);
		assert.ok((await cert.nextRenewal(row)).getTime() > Date.now() + 3 * 86400000);
		assert.equal(reload.mock.callCount(), 0);
	});
	const before = await db("certificate").first();
	await cert.renew(access, { id: 1 }, { dryRun: true });
	assert.ok(calls[0].includes("--dry-run"));
	assert.equal(calls[0][calls[0].indexOf("--preferred-challenges") + 1], "http");
	assert.ok(!calls[0].includes("--force-renewal"));
	assert.deepEqual(await db("certificate").first(), before);
	assert.equal(reload.mock.callCount(), 0);
	assert.equal(log.mock.callCount(), 0);
	const result = await cert.renew(access, { id: 1 });
	assert.ok(calls[1].includes("--force-renewal"));
	assert.ok(result.renewal_status.last_success);
	assert.notEqual(result.expires_on, row.expires_on);
	assert.equal(result.meta.dns_provider_credentials, undefined);
	assert.equal(log.mock.calls[0].arguments[1].meta.meta.dns_provider_credentials, undefined);
	assert.equal(reload.mock.callCount(), 1);

	const { default: nginx } = await import("../internal/nginx.js");
	const { default: hosts } = await import("../internal/host.js");
	const { default: users } = await import("../models/user.js");
	const events = [];
	t.mock.method(users, "query", () => db("user"));
	await db.schema.createTable("user", (table) => {
		table.increments("id");
		table.integer("is_deleted").defaultTo(0);
		table.text("email");
	});
	await db("user").insert({ email: "admin@example.org" });
	access.token = { getUserId: () => 1 };
	t.mock.method(hosts, "getHostsWithDomains", async () => {
		events.push("lookup");
		return { total_count: 1, proxy_hosts: [{}], redirection_hosts: [], dead_hosts: [] };
	});
	for (const method of [
		"bulkDeleteConfigs",
		"generateLetsEncryptRequestConfig",
		"reload",
		"deleteLetsEncryptRequestConfig",
		"bulkGenerateConfigs",
	]) {
		t.mock.method(nginx, method, async () => events.push(method));
	}
	await t.test("DNS issuance leaves hosts alone and bounds only the display name", async (t) => {
		const domains = Array.from({ length: 30 }, (_, n) => `host-${n}.example.org`);
		t.mock.method(cert, "requestLetsEncryptSslWithDnsChallenge", async ({ id }) => {
			await assert.rejects(cert.renew(access, { id }), /already running/);
			await assert.rejects(cert.delete(access, { id }), /already running/);
		});
		const issued = await cert.create(access, {
			provider: "letsencrypt",
			domain_names: [...domains],
			meta: { dns_challenge: true },
		});
		assert.equal(issued.nice_name.length, 255);
		assert.deepEqual(issued.domain_names, domains.sort());
		assert.deepEqual(events, []);
	});
	for (const fail of [false, true]) {
		await t.test(`HTTP issuance restores hosts before reload (failure: ${fail})`, async (t) => {
			events.length = 0;
			t.mock.method(cert, "requestLetsEncryptSsl", async () => {
				events.push("request");
				if (fail) throw new Error("challenge failed");
			});
			const issued = cert.issueHttpCertificate({ id: 1, domain_names: ["example.org"] }, "admin@example.org");
			if (fail) await assert.rejects(issued, /challenge failed/);
			else await issued;
			assert.deepEqual(events, [
				"lookup",
				"bulkDeleteConfigs",
				"generateLetsEncryptRequestConfig",
				"reload",
				"request",
				"deleteLetsEncryptRequestConfig",
				"bulkGenerateConfigs",
				"reload",
			]);
		});
	}

	await t.test("Cloudflare dry runs use fresh credentials, propagation and sanitized errors", async (t) => {
		const dir = fs.mkdtempSync(path.join(tmpdir(), "npm-dns-"));
		t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
		const file = path.join(dir, "credentials");
		t.mock.method(cert, "getCredentialsPath", () => file);
		const secret = randomUUID();
		const credentials = `dns_cloudflare_api_token = ${secret}`;
		const meta = {
			dns_challenge: true,
			dns_provider: "cloudflare",
			dns_provider_credentials: credentials,
			propagation_seconds: 123,
		};
		await db("certificate")
			.where({ id: 1 })
			.update({ meta: JSON.stringify(meta) });
		fs.writeFileSync(file, "outdated");
		t.mock.method(utils, "execFile", async (_, args) => {
			assert.ok(args.includes("--dry-run"));
			assert.equal(args[args.indexOf("--dns-cloudflare-credentials") + 1], file);
			assert.equal(args[args.indexOf("--dns-cloudflare-propagation-seconds") + 1], "123");
			assert.equal(fs.readFileSync(file, "utf8"), credentials);
			if (process.platform !== "win32") assert.equal(fs.statSync(file).mode & 0o777, 0o600);
			throw new error.CommandError(`Cloudflare: 9109 Invalid access token ${secret}`, 1);
		});
		await assert.rejects(cert.renew(access, { id: 1 }, { dryRun: true }), (err) => {
			assert.match(err.message, /Cloudflare rejected/);
			assert.ok(!err.message.includes(secret));
			return true;
		});
		assert.ok(!fs.existsSync(file));
		await db("certificate").where({ id: 1 }).update({ meta: row.meta });
	});

	await t.test(
		"quick issuance keeps credentials out of host and audit storage, including old API reads",
		async () => {
			const meta = { dns_provider: "cloudflare", dns_provider_credentials: randomUUID() };
			for (const name of ["proxy_host", "redirection_host", "dead_host", "stream", "audit-log"]) {
				const { default: Row } = await import(`../models/${name}.js`);
				Row.knex(db);
				const payload = name === "audit-log" ? { meta, certificate: { meta } } : meta;
				const original = JSON.stringify(payload);
				const stored = Row.fromJson({ meta: payload }).$toDatabaseJson();
				const legacy = Row.fromDatabaseJson({ meta: original });
				for (const value of [stored.meta, legacy.meta]) {
					assert.ok(!JSON.stringify(value).includes(meta.dns_provider_credentials));
					assert.ok(JSON.stringify(value).includes("cloudflare"));
				}
				assert.equal(JSON.stringify(payload), original);
			}
		},
	);

	await t.test("broken renewal links and network failures give distinct actionable errors", async (t) => {
		for (const [message, hint] of [
			["expected /etc/letsencrypt/live/npm-1/cert.pem to be a symlink", /Restore .*letsencrypt/],
			["Failed to establish a new connection: Network is unreachable", /outbound HTTPS/],
			["No TXT record found", /propagation wait/],
		]) {
			const run = t.mock.method(utils, "execFile", async () => {
				throw new error.CommandError(message, 1);
			});
			await assert.rejects(cert.renew(access, { id: 1 }, { dryRun: true }), hint);
			run.mock.restore();
		}
	});
	await t.test("all four host types block deletion, including disabled hosts", async () => {
		for (const table of ["proxy_host", "redirection_host", "dead_host", "stream"]) {
			await db.schema.createTable(table, (t) => {
				t.increments("id");
				t.integer("is_deleted").defaultTo(0);
				t.integer("enabled").defaultTo(0);
				t.integer("certificate_id");
			});
		}
		for (const table of ["proxy_host", "redirection_host", "dead_host", "stream"]) {
			await db(table).insert({ certificate_id: 1 });
			const listed = (await cert.getAll(access, [`${table}s`])).find((item) => item.id === 1);
			assert.equal(listed[`${table}s`].length, 1);
			await assert.rejects(cert.delete(access, { id: 1 }), /Certificate is in use/);
			assert.equal((await db("certificate").where({ id: 1 }).first()).is_deleted, 0);
			await db(table).update({ is_deleted: 1 });
		}
	});

	await t.test("deletion excludes concurrent renewals and handles a failed expired-certificate revoke", async (t) => {
		const cleanup = t.mock.method(cert, "removeLetsEncryptFiles", () => []);
		const run = t.mock.method(utils, "execFile", async (_, args) => {
			assert.equal(args[0], "revoke");
			await assert.rejects(cert.renew(access, { id: 1 }), /already running/);
			throw new error.CommandError("Certificate has expired", 1);
		});
		await db("certificate").where({ id: 1 }).update({ expires_on: "2000-01-01 00:00:00" });
		assert.equal(await cert.delete(access, { id: 1 }), true);
		assert.equal(cleanup.mock.callCount(), 1);
		await assert.rejects(cert.renew(access, { id: 1 }), error.ItemNotFoundError);
		assert.equal(run.mock.callCount(), 1);
	});

	for (const type of ["proxy_host", "redirection_host", "dead_host"]) {
		await t.test(`${type} preserves SSL toggles on quick creation and clears them on detach`, async (t) => {
			const { default: Host } = await import(`../models/${type}.js`);
			const { default: service } = await import(`../internal/${type.replace("_", "-")}.js`);
			const flags = ["ssl_forced", "http2_support", "hsts_enabled", "hsts_subdomains"];
			Host.knex(db);
			await db.schema.alterTable(type, (table) => {
				for (const key of flags) table.integer(key).defaultTo(0);
				for (const key of ["domain_names", "created_on", "modified_on", "meta", "advanced_config"])
					table.text(key);
				table.integer("owner_user_id");
			});
			t.mock.method(hosts, "isHostnameTaken", async () => ({ is_taken: false }));
			t.mock.method(nginx, "configure", async () => ({}));
			t.mock.method(service, "get", async (_, { id }) => Host.query().findById(id));
			const issue = t.mock.method(cert, "createQuickCertificate", async () => ({ id: 2 }));
			const created = await service.create(access, {
				domain_names: ["example.org"],
				certificate_id: "new",
				...Object.fromEntries(flags.map((key) => [key, true])),
			});
			assert.equal(created.certificate_id, 2);
			for (const key of flags) assert.equal(created[key], true, key);
			await service.update(access, { id: created.id, certificate_id: 0 });
			const detached = await Host.query().findById(created.id);
			for (const key of flags) assert.equal(detached[key], false, key);
			assert.equal(issue.mock.callCount(), 1);
		});
	}
});
