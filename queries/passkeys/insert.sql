INSERT INTO passkeys (
    [id],
    [user_id],
    [public_key],
    [public_key_algorithm],
    [format],
    [aaguid],
    [flags],
    [transports]
) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING *
