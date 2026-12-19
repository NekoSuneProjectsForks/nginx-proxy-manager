import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { createArchive } from "../lib/backup.js";

test("backup requires both volumes and archives the snapshot instead of live SQLite files", async (t) => {
	// Git for Windows puts GNU tar ahead of system tar and treats drive letters as remote hosts.
	if (process.platform === "win32") {
		const original = process.env.PATH;
		process.env.PATH = `${path.join(process.env.SystemRoot, "System32")};${original}`;
		t.after(() => {
			process.env.PATH = original;
		});
	}
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "npm-test-"));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	const tmp = path.join(root, "staging");
	for (const file of [
		"data/logs/access",
		"data/live.db",
		"data/live.db-wal",
		"data/keys.json",
		"staging/npm-backup/database.sqlite",
	]) {
		const target = path.join(root, file);
		fs.mkdirSync(path.dirname(target), { recursive: true });
		fs.writeFileSync(target, file);
	}
	const live = path.join(root, "data/live.db");
	await assert.rejects(createArchive(root, tmp, live));
	fs.mkdirSync(path.join(root, "etc/letsencrypt"), { recursive: true });
	fs.writeFileSync(path.join(root, "etc/letsencrypt/cert.pem"), "fixture");
	const archive = await createArchive(root, tmp, live);
	const entries = execFileSync("tar", ["-tzf", archive], { encoding: "utf8" });
	assert.match(entries, /npm-backup\/database.sqlite/);
	assert.match(entries, /data\/keys.json/);
	assert.match(entries, /etc\/letsencrypt\/cert.pem/);
	assert.doesNotMatch(entries, /live.db|logs/);
});
