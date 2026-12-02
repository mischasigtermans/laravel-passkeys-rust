use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("email");
            table.string("password");
            table.string("remember_token").nullable();
            table.timestamps();
        })
        .await
}
