use laravel::db::{AnyTransaction, Driver};

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let driver = tx.driver();
    tx.schema()
        .create("passkeys", |table| {
            table.id();
            // Text, so users keyed by integers, UUIDs and ULIDs all fit. MySQL and MariaDB compare
            // text without case by default, so the column compares bytes there, as elsewhere.
            let user_id = table.string("user_id");
            if matches!(driver, Driver::MySql | Driver::MariaDb) {
                user_id.charset("utf8mb4").collation("utf8mb4_bin");
            }
            // The random handle the authenticator stores with the passkey and sends back at login.
            table.string("user_handle");
            // The SHA-256 of the passkey's ID, in hex: IDs run to 1023 bytes, too long for an index.
            table.char("credential_hash").length(64).unique();
            table.string("name");
            table.text("credential");
            table.timestamp("last_used_at").nullable();
            table.timestamps();

            table.index(["user_id"]);
            table.index(["user_handle"]);
        })
        .await
}
