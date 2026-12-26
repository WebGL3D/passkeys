UPDATE users SET
  [email_hash] = ?,
  [updated] = unixepoch('subsec') * 1000
WHERE [email_hash] = ?
RETURNING *
