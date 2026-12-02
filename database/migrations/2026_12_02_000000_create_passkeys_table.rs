use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("passkeys", |table| {
            table.id();
            // Text, so users keyed by integers, UUIDs and ULIDs all fit.
            table.string("user_id");
            // The random handle the authenticator stores with the passkey and sends back at login.
            table.string("user_handle");
            // Base64url, so binary IDs survive every database's text columns.
            table.string("credential_id").unique();
            table.string("name");
            table.text("credential");
            table.timestamp("last_used_at").nullable();
            table.timestamps();

            table.index(["user_id"]);
            table.index(["user_handle"]);
        })
        .await
}
