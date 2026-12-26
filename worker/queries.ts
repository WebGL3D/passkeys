import { env } from 'cloudflare:workers';
import CHALLENGES_REDEEM from '../queries/challenges/delete.sql';
import CHALLENGES_INSERT from '../queries/challenges/insert.sql';
import PASSKEYS_DELETE from '../queries/passkeys/delete.sql';
import PASSKEYS_INSERT from '../queries/passkeys/insert.sql';
import PASSKEYS_SELECT_USER_ID from '../queries/passkeys/select-by-userid.sql';
import PASSKEYS_CREATE_TABLE from '../queries/passkeys/table.sql';
import PASSKEYS_UPDATE_LAST_USED from '../queries/passkeys/update-last-used.sql';
import PASSKEYS_UPDATE_SIGN_COUNT from '../queries/passkeys/update-sign-count.sql';
import USERS_DELETE from '../queries/users/delete.sql';
import USERS_INSERT from '../queries/users/insert.sql';
import USERS_SELECT_EMAIL_HASH from '../queries/users/select-by-email-hash.sql';
import USERS_CREATE_TABLE from '../queries/users/table.sql';
import USERS_UPDATE_EMAIL_HASH from '../queries/users/update-email-hash.sql';

/* Challenges */
const CHALLENGES_CREATE_TABLE = `CREATE TABLE IF NOT EXISTS challenges(
    /* The challenge token itself */
    id         TEXT PRIMARY KEY,

    /* The hash of the email address the challenge belongs to */
    email_hash TEXT NOT NULL,

    /* A timestamp for when the challenge will expire */
    expiration    INTEGER DEFAULT((unixepoch('subsec') * 1000) + ${Number(env.CHALLENGE_EXPIRATION_SECONDS) * 1000})
);

/* Cleanup old challenges */
DELETE FROM challenges WHERE expiration < (unixepoch('subsec') * 1000);
`;

const QUERIES: { [name: string]: string } = {
  /* Passkeys */
  PASSKEYS_SELECT_USER_ID: PASSKEYS_CREATE_TABLE + PASSKEYS_SELECT_USER_ID,
  PASSKEYS_INSERT: PASSKEYS_CREATE_TABLE + PASSKEYS_INSERT,
  PASSKEYS_UPDATE_SIGN_COUNT:
    PASSKEYS_CREATE_TABLE + PASSKEYS_UPDATE_SIGN_COUNT,
  PASSKEYS_UPDATE_LAST_USED: PASSKEYS_CREATE_TABLE + PASSKEYS_UPDATE_LAST_USED,
  PASSKEYS_DELETE: PASSKEYS_CREATE_TABLE + PASSKEYS_DELETE,

  /* Challenges */
  CHALLENGES_INSERT: CHALLENGES_CREATE_TABLE + CHALLENGES_INSERT,
  CHALLENGES_REDEEM: CHALLENGES_CREATE_TABLE + CHALLENGES_REDEEM,

  /* Users */
  USERS_SELECT_EMAIL_HASH: USERS_CREATE_TABLE + USERS_SELECT_EMAIL_HASH,
  USERS_INSERT: USERS_CREATE_TABLE + USERS_INSERT,
  USERS_UPDATE_EMAIL_HASH: USERS_CREATE_TABLE + USERS_UPDATE_EMAIL_HASH,
  USERS_DELETE: USERS_CREATE_TABLE + USERS_DELETE,
};

export default QUERIES;
