export async function up(knex) {
	if (!(await knex.schema.hasColumn("proxy_host", "gzip_mode"))) {
		await knex.schema.alterTable("proxy_host", (table) => {
			table.string("gzip_mode", 7).notNullable().defaultTo("inherit");
		});
	}
}

export async function down(knex) {
	if (await knex.schema.hasColumn("proxy_host", "gzip_mode")) {
		await knex.schema.alterTable("proxy_host", (table) => table.dropColumn("gzip_mode"));
	}
}
