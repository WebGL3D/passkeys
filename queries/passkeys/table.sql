CREATE TABLE IF NOT EXISTS passkeys(
  /* Maps to https://developer.mozilla.org/en-US/docs/Web/API/PublicKeyCredential/id */
  id         TEXT PRIMARY KEY,

  /* The ID of the user that the passkey belongs to */
  user_id TEXT,

  /* The public key PEM that belongs to the passkey */
  public_key TEXT,

  /* The algorithm for the public key */
  public_key_algorithm INTEGER,

  /* The format of the passkey at initial attestation */
  format TEXT,

  /* The Authenticator Attestation Globally Unique Identifier */
  aaguid TEXT,

  /* How many times the private key has signed a challenge */
  sign_count INTEGER DEFAULT(0),

  /* The flags the passkey had at signup */
  flags INTEGER,

  /* A CSV of the transports array the passkey had at signup */
  transports STRING,

  /* A timestamp for when the passkey was created */
  created    INTEGER DEFAULT(unixepoch('subsec') * 1000),

  /* A timestamp for when the passkey record was last modified */
  updated    INTEGER DEFAULT(unixepoch('subsec') * 1000),

  /* A timestamp for when the passkey was last used for authentication */
  last_used  INTEGER DEFAULT(unixepoch('subsec') * 1000)
);
