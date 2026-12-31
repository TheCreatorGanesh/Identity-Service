CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT NOT NULL,
    client_name TEXT NOT NULL DEFAULT '',
    client_secret_hash TEXT NULL,
    redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    allowed_grant_types TEXT[] NOT NULL DEFAULT '{}',
    allowed_scopes TEXT[] NOT NULL DEFAULT '{}',
    is_confidential BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT pk_oauth_clients PRIMARY KEY (client_id),
    CONSTRAINT ck_oauth_clients_confidential_secret CHECK (
        (is_confidential = FALSE AND client_secret_hash IS NULL)
        OR (is_confidential = TRUE AND client_secret_hash IS NOT NULL AND LENGTH(TRIM(client_secret_hash)) > 0)
    )
);

CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
    code TEXT NOT NULL,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scopes TEXT[] NOT NULL DEFAULT '{}',
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL DEFAULT 'S256',
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT pk_oauth_authorization_codes PRIMARY KEY (code),
    CONSTRAINT fk_oauth_authorization_codes_client FOREIGN KEY (client_id)
        REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
    CONSTRAINT fk_oauth_authorization_codes_user FOREIGN KEY (user_id)
        REFERENCES users (aggregateid) ON DELETE CASCADE,
    CONSTRAINT ck_oauth_authorization_codes_challenge_method CHECK (
        code_challenge_method IN ('S256', 'plain')
    )
);

CREATE INDEX IF NOT EXISTS ix_oauth_authorization_codes_client_id
    ON oauth_authorization_codes (client_id);

CREATE INDEX IF NOT EXISTS ix_oauth_authorization_codes_user_id
    ON oauth_authorization_codes (user_id);

CREATE INDEX IF NOT EXISTS ix_oauth_authorization_codes_expires_at
    ON oauth_authorization_codes (expires_at);

CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    token_hash TEXT NOT NULL,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    scopes TEXT[] NOT NULL DEFAULT '{}',
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    replaced_by_token_id UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT pk_oauth_refresh_tokens PRIMARY KEY (id),
    CONSTRAINT uq_oauth_refresh_tokens_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_oauth_refresh_tokens_client FOREIGN KEY (client_id)
        REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
    CONSTRAINT fk_oauth_refresh_tokens_user FOREIGN KEY (user_id)
        REFERENCES users (aggregateid) ON DELETE CASCADE,
    CONSTRAINT fk_oauth_refresh_tokens_replaced_by FOREIGN KEY (replaced_by_token_id)
        REFERENCES oauth_refresh_tokens (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS ix_oauth_refresh_tokens_client_id
    ON oauth_refresh_tokens (client_id);

CREATE INDEX IF NOT EXISTS ix_oauth_refresh_tokens_user_id
    ON oauth_refresh_tokens (user_id);

CREATE INDEX IF NOT EXISTS ix_oauth_refresh_tokens_replaced_by_token_id
    ON oauth_refresh_tokens (replaced_by_token_id)
    WHERE replaced_by_token_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_oauth_refresh_tokens_expires_at
    ON oauth_refresh_tokens (expires_at);
