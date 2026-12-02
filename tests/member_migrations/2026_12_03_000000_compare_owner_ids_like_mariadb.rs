use laravel::db::AnyTransaction;

/// Compares `user_id` without trailing spaces, as MariaDB's `utf8mb4_bin` does, so `key` equals
/// `key `.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("passkeys", |table| {
            table.string("user_id").collation("rtrim").change();
        })
        .await
}
