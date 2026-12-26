CREATE TABLE IF NOT EXISTS users(
    /* The ID of the user */
    id         TEXT PRIMARY KEY,

    /* The display name the user has chosen */
    display_name TEXT NOT NULL,

    /* The hash of the email address for the user */
    email_hash TEXT NOT NULL UNIQUE,

    /* A timestamp for when the challenge will expire */
    created    INTEGER DEFAULT(unixepoch('subsec') * 1000),

    /* A timestamp for when the user record was last modified */
    updated    INTEGER DEFAULT(unixepoch('subsec') * 1000)
);
