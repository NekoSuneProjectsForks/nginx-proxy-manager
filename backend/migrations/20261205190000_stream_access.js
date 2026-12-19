const columns = ["access_list_id"];

export async function up(knex) {
	for (const column of columns) {
		if (!(await knex.schema.hasColumn("stream", column))) {
			await knex.schema.alterTable("stream", (table) => {
				table.integer(column).unsigned().notNullable().defaultTo(0);
			});
		}
	}
}

export async function down(knex) {
	for (const column of columns) {
		if (await knex.schema.hasColumn("stream", column)) {
			await knex.schema.alterTable("stream", (table) => table.dropColumn(column));
		}
	}
}
