import { migrate as logger } from "../logger.js";

const migrateName = "proxy_host_limits";

/**
 * Per-host upload size limit and proxy timeout (#257, #914). 0 = use the global default.
 *
 * @param   {Object} knex
 * @returns {Promise}
 */
const up = (knex) => {
	logger.info(`[${migrateName}] Migrating Up...`);

	return knex.schema
		.alterTable("proxy_host", (table) => {
			table.integer("client_max_body_size").notNullable().unsigned().defaultTo(0);
			table.integer("proxy_timeout").notNullable().unsigned().defaultTo(0);
		})
		.then(() => {
			logger.info(`[${migrateName}] proxy_host Table altered`);
		});
};

/**
 * Undo Migrate
 *
 * @param   {Object} knex
 * @returns {Promise}
 */
const down = (knex) => {
	logger.info(`[${migrateName}] Migrating Down...`);

	return knex.schema
		.alterTable("proxy_host", (table) => {
			table.dropColumn("client_max_body_size");
			table.dropColumn("proxy_timeout");
		})
		.then(() => {
			logger.info(`[${migrateName}] proxy_host Table altered`);
		});
};

export { up, down };
