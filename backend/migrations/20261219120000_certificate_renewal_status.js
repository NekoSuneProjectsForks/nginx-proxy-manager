export async function up(knex) {
	if (!(await knex.schema.hasColumn("certificate", "renewal_status"))) {
		await knex.schema.alterTable("certificate", (table) => {
			table.text("renewal_status").nullable();
		});
	}
}

export async function down(knex) {
	if (await knex.schema.hasColumn("certificate", "renewal_status")) {
		await knex.schema.alterTable("certificate", (table) => table.dropColumn("renewal_status"));
	}
}
