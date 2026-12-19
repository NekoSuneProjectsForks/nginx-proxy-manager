import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import db from "../db.js";
import { createArchive } from "../lib/backup.js";
import { isSqlite } from "../lib/config.js";
import errs from "../lib/error.js";

/**
 * One-click backup (#168): a .tar.gz with everything needed to rebuild this NPM instance.
 *
 *   data/                        hosts, custom configs, custom certificates, access lists, keys
 *   etc/letsencrypt/             Let's Encrypt certificates and renewal settings
 *   npm-backup/database.sqlite   a consistent copy of the SQLite database (VACUUM INTO), or
 *   npm-backup/database.json     every table as JSON, for MySQL/MariaDB/Postgres
 *
 * Logs, the live SQLite file and the ACME challenge folder are left out.
 */
const internalBackup = {
	/**
	 * @param {Access}   access
	 * @param {Response} res     express response the archive is streamed to
	 */
	download: async (access, res) => {
		await access.can("settings:update");

		const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "npm-backup-"));
		const extra = path.join(tmp, "npm-backup");

		const cleanup = () => fs.rmSync(tmp, { recursive: true, force: true });

		try {
			fs.mkdirSync(extra);
			const knex = db();
			if (isSqlite()) {
				const file = path.join(extra, "database.sqlite");
				await knex.raw("VACUUM INTO ?", [file]);
			} else {
				const tables = await internalBackup.listTables(knex);
				const dump = Object.create(null);
				await knex.transaction(
					async (trx) => {
						for (const table of tables) {
							dump[table] = await trx(table).select("*");
						}
					},
					{ isolationLevel: "repeatable read" },
				);
				fs.writeFileSync(path.join(extra, "database.json"), JSON.stringify(dump));
			}
			fs.writeFileSync(
				path.join(extra, "README.txt"),
				[
					"Nginx Proxy Manager backup",
					`Created: ${new Date().toISOString()}`,
					"",
					"To restore: stop the container, extract data/ into your /data volume and",
					"etc/letsencrypt/ into your /etc/letsencrypt volume. With SQLite, copy",
					"npm-backup/database.sqlite to /data/database.sqlite. Then start the container.",
					"See the docs: Advanced Config > Backup and restore.",
					"",
				].join("\n"),
			);

			// Finish tar before sending HTTP 200. A missing key or unreadable file must fail the download.
			const archive = await createArchive("/", tmp, isSqlite() ? knex.client.config.connection.filename : null);
			if (res.destroyed) return;
			const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
			res.status(200);
			res.set({
				"Content-Type": "application/gzip",
				"Content-Length": fs.statSync(archive).size,
				"Content-Disposition": `attachment; filename="npm-backup-${stamp}.tar.gz"`,
				"Cache-Control": "no-store",
			});
			await pipeline(fs.createReadStream(archive), res);
		} catch (err) {
			if (!res.destroyed) throw new errs.InternalError(`Backup failed: ${err.message}`);
		} finally {
			cleanup();
		}
	},

	listTables: async (knex) => {
		const client = knex.client.config.client;
		if (client === "pg" || client === "postgres" || client === "postgresql") {
			const r = await knex.raw("SELECT tablename AS name FROM pg_tables WHERE schemaname = current_schema()");
			return r.rows.map((x) => x.name);
		}
		const r = await knex.raw("SHOW TABLES");
		return r[0].map((row) => Object.values(row)[0]);
	},
};

export default internalBackup;
