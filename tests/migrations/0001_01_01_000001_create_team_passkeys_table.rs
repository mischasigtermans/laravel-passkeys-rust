use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("team_passkeys", |table| {
            table.id();
            table.foreign_id("user_id").constrained().cascade_on_delete();
            table.string("team");
            table.string("name");
            table.string("credential_id").unique();
            table.json("credential");
            table.timestamp("last_used_at").nullable();
            table.timestamps();
        })
        .await
}
