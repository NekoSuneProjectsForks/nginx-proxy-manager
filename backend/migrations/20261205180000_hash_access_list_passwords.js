import { hashAccessPassword, isApr1Hash } from "../lib/access-password.js";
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
		if (!row.password || isApr1Hash(row.password)) {
			continue;
		}
		const hash = await hashAccessPassword(row.password);
		await knex("access_list_auth").where({ id: row.id, password: row.password }).update({ password: hash });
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
