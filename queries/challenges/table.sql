CREATE TABLE IF NOT EXISTS challenges(
    /* The challenge token itself */
    id         TEXT PRIMARY KEY,

    /* The hash of the email address the challenge belongs to */
    email_hash TEXT NOT NULL,

    /* A timestamp for when the challenge will expire */
    expiration    INTEGER DEFAULT((unixepoch('subsec') * 1000) + (${env.CHALLENGE_EXPIRATION_SECONDS} * 1000))
);

/* Cleanup old challenges */
DELETE FROM challenges WHERE expiration < (unixepoch('subsec') * 1000);
