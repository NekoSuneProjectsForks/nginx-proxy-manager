import { execFile } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

export async function createArchive(root, tmp, sqliteFile) {
	const archive = path.join(tmp, "backup.tar.gz");
	const args = ["-czf", archive, "--exclude=data/logs", "--exclude=data/letsencrypt-acme-challenge"];
	// Exclude both the default path and any configured live database, including WAL and journal files.
	const files = new Set(["data/database.sqlite"]);
	if (sqliteFile) files.add(path.relative(root, sqliteFile).split(path.sep).join("/"));
	for (const file of files) {
		if (!file.startsWith("data/")) continue;
		if (/[*?[\]]/.test(file)) throw new Error("Unsupported wildcard in SQLite filename");
		args.push(`--exclude=${file}`, `--exclude=${file}-wal`, `--exclude=${file}-shm`, `--exclude=${file}-journal`);
	}
	await run("tar", [...args, "-C", root, "data", "etc/letsencrypt", "-C", tmp, "npm-backup"]);
	return archive;
}
