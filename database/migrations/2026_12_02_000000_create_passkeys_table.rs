use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("passkeys", |table| {
            table.id();
            // Text, so users keyed by integers, UUIDs and ULIDs all fit. For events and display.
            table.string("user_id");
            // The SHA-256 of `user_id`, in hex, which every ownership check compares. Collations
            // that ignore case or trailing spaces can't make two owners' keys equal.
            table.char("user_key").length(64);
            // The random handle the authenticator stores with the passkey and sends back at login.
            table.string("user_handle");
            // The SHA-256 of the passkey's ID, in hex: IDs run to 1023 bytes, too long for an index.
            table.char("credential_hash").length(64).unique();
            table.string("name");
            table.text("credential");
            table.timestamp("last_used_at").nullable();
            table.timestamps();

            table.index(["user_key"]);
            table.index(["user_handle"]);
        })
        .await
}
