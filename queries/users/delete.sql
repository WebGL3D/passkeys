/* Delete data related to the user first */
DELETE FROM challenges WHERE [email_hash] = ?;
DELETE FROM passkeys WHERE [user_id] = (SELECT [id] FROM users WHERE [email_hash] = ?);

/* Then delete the user record itself */
DELETE FROM users WHERE [email_hash] = ? RETURNING *
