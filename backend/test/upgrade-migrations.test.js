import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import knex from "knex";
import { hashAccessPassword, isApr1Hash, renderHtpasswd } from "../lib/access-password.js";
import { up as hashPasswords } from "../migrations/20261205180000_hash_access_list_passwords.js";
import * as streams from "../migrations/20261205190000_stream_access.js";
import * as limits from "../migrations/20261205200000_proxy_host_limits.js";
import * as renewal from "../migrations/20261219120000_certificate_renewal_status.js";
import * as gzip from "../migrations/20261219160000_proxy_host_gzip.js";

const databases = { sqlite: { client: "sqlite3", connection: { filename: ":memory:" }, useNullAsDefault: true } };
// Only use the disposable service databases created for this CI job.
if (process.env.NPM_TEST_DB_PASSWORD) {
	for (const [name, port] of Object.entries({ mysql: 3306, mariadb: 3307, pg: 5432 })) {
		databases[name] = {
			client: name === "pg" ? "pg" : "mysql2",
			connection: {
				host: "127.0.0.1",
				port,
				user: "npm_test",
				password: process.env.NPM_TEST_DB_PASSWORD,
				database: "npm_test",
			},
		};
	}
}

for (const [name, config] of Object.entries(databases)) {
	test(`${name}: upgrade preserves passwords and existing column values across retries`, async (t) => {
		const db = knex(config);
		t.after(() => db.destroy());
		await db.schema.createTable("access_list_auth", (table) => {
			table.increments("id");
			table.string("password");
		});
		for (const table of ["stream", "proxy_host", "certificate"]) {
			await db.schema.createTable(table, (t) => t.increments("id"));
			await db(table).insert({ id: 1 });
		}
		const plain = `-${randomUUID()}`;
		const existing = await hashAccessPassword(randomUUID());
		const inputs = [plain, existing, "", null, `$apr1$${randomUUID()}`];
		await db("access_list_auth").insert(inputs.map((password) => ({ password })));
		const passwords = () => db("access_list_auth").orderBy("id").pluck("password");
		await hashPasswords(db);
		const first = await passwords();
		assert.deepEqual(first.slice(1, 4), inputs.slice(1, 4));
		for (const i of [0, 4]) {
			assert.ok(isApr1Hash(first[i]));
			const salt = first[i].split("$")[2];
			const check = execFileSync("openssl", ["passwd", "-apr1", "-salt", salt, "-stdin"], { input: inputs[i] });
			assert.equal(check.toString().trim(), first[i]);
		}
		assert.equal(await renderHtpasswd([{ username: "user", password: first[0] }]), `user:${first[0]}\n`);
		if (process.env.NPM_TEST_DB_PASSWORD) {
			const dir = mkdtempSync(join(tmpdir(), "npm-auth-"));
			t.after(() => rmSync(dir, { recursive: true }));
			const file = join(dir, "htpasswd");
			writeFileSync(file, await renderHtpasswd([{ username: "user", password: first[0] }]));
			execFileSync("htpasswd", ["-iv", file, "user"], { input: plain + "\n" });
		}
		await hashPasswords(db);
		assert.deepEqual(await passwords(), first);
		const invalid = randomUUID() + "\n";
		await db("access_list_auth").insert({ password: invalid });
		await assert.rejects(hashPasswords(db), /Unsupported/);
		assert.deepEqual(await passwords(), [...first, invalid]);

		await streams.up(db);
		await limits.up(db);
		await gzip.up(db);
		await renewal.up(db);
		assert.equal((await db("stream").first()).access_list_id, 0);
		assert.equal((await db("proxy_host").first()).proxy_timeout, 0);
		await db("stream").update({ access_list_id: 5 });
		assert.equal((await db("proxy_host").first()).gzip_mode, "inherit");
		await db("proxy_host").update({ gzip_mode: "off", proxy_timeout: 30, client_max_body_size: 10 });
		await streams.up(db);
		await limits.up(db);
		await gzip.up(db);
		await renewal.up(db);
		assert.equal((await db("stream").first()).access_list_id, 5);
		assert.deepEqual(
			{ ...(await db("proxy_host").first()) },
			{ id: 1, gzip_mode: "off", proxy_timeout: 30, client_max_body_size: 10 },
		);
		await renewal.down(db);
		await streams.down(db);
		await gzip.down(db);
		assert.equal(await db.schema.hasColumn("proxy_host", "gzip_mode"), false);
		await limits.down(db);
		assert.equal(await db.schema.hasColumn("proxy_host", "proxy_timeout"), false);
	});
}
