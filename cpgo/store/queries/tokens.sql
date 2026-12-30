-- name: MintToken :one
INSERT INTO proxy_token (token_hash, kind, principal, roles, name, expires_at)
VALUES (sqlc.arg(token_hash), sqlc.arg(kind), sqlc.arg(principal), '[]'::jsonb, sqlc.arg(name), now() + (sqlc.arg(ttl)::bigint * interval '1 second')) RETURNING id, expires_at;

-- name: MintPAT :one
INSERT INTO proxy_token (token_hash, kind, principal, roles, name, scope, expires_at)
VALUES (sqlc.arg(token_hash), 'PAT', sqlc.arg(principal), '[]'::jsonb, sqlc.arg(name), sqlc.arg(scope),
        now() + (sqlc.arg(ttl)::bigint * interval '1 second')) RETURNING id, expires_at;

-- name: WireTokens :many
SELECT id, kind, principal, name, scope, created_at, expires_at, revoked_at, last_used_at FROM proxy_token
WHERE principal = $1 AND kind IN ('SESSION', 'USER', 'PAT') ORDER BY created_at DESC;

-- name: WireToken :one
SELECT id, kind, principal, name, scope, created_at, expires_at, revoked_at, last_used_at FROM proxy_token WHERE id = $1;

-- name: RevokeWireToken :execrows
UPDATE proxy_token SET revoked_at = now() WHERE id = $1 AND principal = $2 AND revoked_at IS NULL;

-- name: LivePAT :one
-- A live PAT of an active principal, by its secret's hash.
SELECT t.id, t.principal, t.scope, t.expires_at FROM proxy_token t
WHERE t.token_hash = $1 AND t.kind = 'PAT' AND t.revoked_at IS NULL AND t.expires_at > now()
  AND NOT EXISTS (SELECT 1 FROM app_user u WHERE u.principal = t.principal AND NOT u.active);

-- name: TouchToken :exec
UPDATE proxy_token SET last_used_at = now() WHERE id = $1;
