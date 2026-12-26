UPDATE passkeys SET
  [updated] = unixepoch('subsec') * 1000,
  [last_used] = unixepoch('subsec') * 1000
WHERE [id] = ?
RETURNING *
