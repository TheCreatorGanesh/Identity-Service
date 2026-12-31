# Table: `oauth_refresh_tokens`

Stores SHA-256 hashes of OAuth 2.0 refresh tokens, supporting atomic rotation, reuse detection, and chain revocation per RFC 6749 and RFC 7009.

- **Migration(s)**: `src/IdentityService.Infrastructure/Migrations/003_CreateOAuthTables.sql`
- **Repository**: `src/IdentityService.Infrastructure/Repositories/PostgresOAuthRefreshTokenRepository.cs`

## Columns

| Column | Type | Nullable | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `id` | `UUID` | No | `gen_random_uuid()` | Primary key; unique token record identifier |
| `token_hash` | `TEXT` | No | — | Unique lowercase hex SHA-256 hash of the opaque refresh token |
| `client_id` | `TEXT` | No | — | FK to `oauth_clients(client_id)` identifying the owning client |
| `user_id` | `TEXT` | No | — | FK to `users(aggregateid)` identifying the owning user |
| `scopes` | `TEXT[]` | No | `'{}'` | Granted scopes (refresh requests may only downscope within this set) |
| `expires_at` | `TIMESTAMPTZ` | No | — | Expiration timestamp (30-day TTL in `OAuthTokenService`) |
| `revoked_at` | `TIMESTAMPTZ` | Yes | `NULL` | Timestamp when the token was revoked or rotated (`NULL` = active) |
| `replaced_by_token_id` | `UUID` | Yes | `NULL` | Self-referencing FK to the replacement token created during rotation |
| `created_at` | `TIMESTAMPTZ` | No | `NOW()` | Creation timestamp |

## Constraints & Foreign Keys

| Name | Type | Definition |
| :--- | :--- | :--- |
| `pk_oauth_refresh_tokens` | Primary Key | `PRIMARY KEY (id)` |
| `uq_oauth_refresh_tokens_token_hash` | Unique | `UNIQUE (token_hash)` |
| `fk_oauth_refresh_tokens_client` | Foreign Key | `FOREIGN KEY (client_id) REFERENCES oauth_clients (client_id) ON DELETE CASCADE` |
| `fk_oauth_refresh_tokens_user` | Foreign Key | `FOREIGN KEY (user_id) REFERENCES users (aggregateid) ON DELETE CASCADE` |
| `fk_oauth_refresh_tokens_replaced_by` | Foreign Key | `FOREIGN KEY (replaced_by_token_id) REFERENCES oauth_refresh_tokens (id) ON DELETE SET NULL` |

## Indexes

| Name | Type | Columns | Notes |
| :--- | :--- | :--- | :--- |
| `pk_oauth_refresh_tokens` | Unique (PK) | `(id)` | Created automatically by primary key |
| `uq_oauth_refresh_tokens_token_hash` | Unique | `(token_hash)` | Fast lookup during refresh & revocation; prevents duplicate hashes |
| `ix_oauth_refresh_tokens_client_id` | B-tree | `(client_id)` | Supports FK lookups and cascades |
| `ix_oauth_refresh_tokens_user_id` | B-tree | `(user_id)` | Supports per-user revocation queries and cascades |
| `ix_oauth_refresh_tokens_replaced_by_token_id` | Partial B-tree | `(replaced_by_token_id) WHERE replaced_by_token_id IS NOT NULL` | Indexes only rotated tokens to trace rotation chains efficiently |
| `ix_oauth_refresh_tokens_expires_at` | B-tree | `(expires_at)` | Supports expiry checks and cleanup jobs |

## Functions & Procedures Involved

- **PostgreSQL functions/procedures**: None custom (uses `gen_random_uuid()` from `pgcrypto` and built-in `NOW()`).
- **Repository operations** (`PostgresOAuthRefreshTokenRepository`):
  - `CreateAsync(refreshToken)` — inserts a new hashed refresh token.
  - `GetByTokenHashAsync(tokenHash)` — fetches token metadata by `token_hash`.
  - `RevokeAsync(tokenId, revokedAt)` — marks an active token (`revoked_at IS NULL`) as revoked.
  - `RotateAsync(currentTokenId, replacementToken)` — runs in a **database transaction** with row-level locking (`SELECT ... FOR UPDATE` checking `revoked_at IS NULL AND expires_at > NOW()`), inserts the replacement token, then updates the old token's `revoked_at` and `replaced_by_token_id`.
  - `RevokeAllForUserAsync(userId, clientId?)` — revokes all active tokens for a user (optionally scoped to a specific `client_id`).

## Notes

- **Reuse detection**: When `OAuthTokenService` receives a refresh token with `revoked_at IS NOT NULL`, it calls `RevokeAllForUserAsync(userId, clientId)` to invalidate the entire active token chain.
- **Revocation chaining**: When `POST /oauth/revoke` revokes a token that already has `replaced_by_token_id IS NOT NULL`, it likewise calls `RevokeAllForUserAsync(userId, clientId)`.
- Plaintext refresh tokens are returned to the client once and never stored in this table.
