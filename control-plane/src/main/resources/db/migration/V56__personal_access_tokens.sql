-- A PAT (personal access token) is a long-lived token a person generates for an agent or a client: it
-- carries its scopes in `scope`. Like every token it expires.
ALTER TABLE proxy_token DROP CONSTRAINT proxy_token_mcp_metadata_ck;
ALTER TABLE proxy_token ADD CONSTRAINT proxy_token_mcp_metadata_ck CHECK (
    (kind IN ('MCP_ACCESS', 'MCP_REFRESH')
        AND resource IS NOT NULL
        AND client_id IS NOT NULL
        AND scope IS NOT NULL
        AND refresh_family IS NOT NULL
        AND consent_id IS NOT NULL
        AND roles = '[]'::jsonb)
    OR
    (kind = 'PAT'
        AND scope IS NOT NULL
        AND roles = '[]'::jsonb
        AND resource IS NULL
        AND client_id IS NULL
        AND refresh_family IS NULL
        AND consent_id IS NULL
        AND rotated_from IS NULL
        AND rotated_at IS NULL)
    OR
    (kind NOT IN ('MCP_ACCESS', 'MCP_REFRESH', 'PAT')
        AND resource IS NULL
        AND client_id IS NULL
        AND scope IS NULL
        AND refresh_family IS NULL
        AND consent_id IS NULL
        AND rotated_from IS NULL
        AND rotated_at IS NULL)
);
