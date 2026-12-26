UPDATE passkeys SET
  [sign_count] = ?,
  [updated] = unixepoch('subsec') * 1000,
  [last_used] = unixepoch('subsec') * 1000
WHERE [id] = ?
AND [sign_count] < ?
RETURNING *
