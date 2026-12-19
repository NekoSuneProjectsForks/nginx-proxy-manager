const columns = ["client_max_body_size", "proxy_timeout"];

export async function up(knex) {
	for (const column of columns) {
		if (!(await knex.schema.hasColumn("proxy_host", column))) {
			await knex.schema.alterTable("proxy_host", (table) => {
				table.integer(column).unsigned().notNullable().defaultTo(0);
			});
		}
	}
}

export async function down(knex) {
	for (const column of columns) {
		if (await knex.schema.hasColumn("proxy_host", column)) {
			await knex.schema.alterTable("proxy_host", (table) => table.dropColumn(column));
		}
	}
}
