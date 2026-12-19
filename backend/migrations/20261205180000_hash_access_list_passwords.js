import utils from "../lib/utils.js";
import { migrate as logger } from "../logger.js";

const migrateName = "hash_access_list_passwords";

/**
 * Access-list passwords used to be stored in plain text (#4600).
 * Replace every plain-text password with its apr1 hash (the same hash the htpasswd file uses).
 *
 * @param   {Object} knex
 * @returns {Promise}
 */
const up = async (knex) => {
	logger.info(`[${migrateName}] Migrating Up...`);

	const rows = await knex("access_list_auth").select("id", "password");
	let count = 0;
	for (const row of rows) {
		if (!row.password || row.password.startsWith("$apr1$")) {
			continue;
		}
		const hash = (await utils.execFile("openssl", ["passwd", "-apr1", row.password])).trim();
		await knex("access_list_auth").where("id", row.id).update({ password: hash });
		count++;
	}
	logger.info(`[${migrateName}] ${count} access list password(s) hashed`);
};

/**
 * Hashes can't be turned back into passwords, so there is nothing to undo.
 *
 * @returns {Promise}
 */
const down = () => {
	logger.warn(`[${migrateName}] You can't migrate down this one.`);
	return Promise.resolve(true);
};

export { up, down };
