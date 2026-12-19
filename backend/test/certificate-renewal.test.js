import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";
import knex from "knex";
import { up } from "../migrations/20261219120000_certificate_renewal_status.js";

test("renewal only updates live dates and reloads after a real success", async (t) => {
	// Bind models to a disposable database without reading production keys or configuration.
	const db = knex({ client: "sqlite3", connection: { filename: ":memory:" }, useNullAsDefault: true });
	t.after(() => db.destroy());
	const hook = registerHooks({
		load(url, context, next) {
			if (url === new URL("../db.js", import.meta.url).href) {
				return { format: "module", shortCircuit: true, source: "export default () => undefined;" };
			}
			if (url === new URL("../models/now_helper.js", import.meta.url).href) {
				return { format: "module", shortCircuit: true, source: "export default () => new Date().toISOString();" };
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
		for (const field of ["provider", "domain_names", "meta", "expires_on", "modified_on"]) table.text(field);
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
	const before = await db("certificate").first();
	await cert.renew(access, { id: 1 }, { dryRun: true });
	assert.ok(calls[0].includes("--dry-run"));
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
});
