import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import db from "../db.js";
import { isSqlite } from "../lib/config.js";
import errs from "../lib/error.js";
import { global as logger } from "../logger.js";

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
		fs.mkdirSync(extra);
		const cleanup = () => fs.rmSync(tmp, { recursive: true, force: true });

		try {
			const knex = db();
			if (isSqlite()) {
				const file = path.join(extra, "database.sqlite");
				await knex.raw("VACUUM INTO ?", [file]);
			} else {
				const tables = await internalBackup.listTables(knex);
				const dump = {};
				for (const table of tables) {
					dump[table] = await knex(table).select("*");
				}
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
		} catch (err) {
			cleanup();
			throw new errs.InternalError(`Backup failed: ${err.message}`);
		}

		const args = [
			"-czf",
			"-",
			"--ignore-failed-read",
			"--exclude=data/logs",
			"--exclude=data/database.sqlite",
			"--exclude=data/database.sqlite-*",
			"--exclude=data/letsencrypt-acme-challenge",
			"-C",
			"/",
		];
		for (const dir of ["data", "etc/letsencrypt"]) {
			if (fs.existsSync(`/${dir}`)) {
				args.push(dir);
			}
		}
		args.push("-C", tmp, "npm-backup");

		const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
		res.status(200);
		res.set({
			"Content-Type": "application/gzip",
			"Content-Disposition": `attachment; filename="npm-backup-${stamp}.tar.gz"`,
			"Cache-Control": "no-store",
		});

		const tar = spawn("tar", args, { stdio: ["ignore", "pipe", "pipe"] });
		tar.stdout.pipe(res);
		tar.stderr.on("data", (d) => logger.warn(`backup: ${String(d).trim()}`));
		tar.on("close", (code) => {
			cleanup();
			if (code !== 0) {
				logger.error(`Backup archive exited with code ${code}`);
			}
		});
		res.on("close", () => {
			if (tar.exitCode === null) {
				tar.kill();
			}
		});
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
