# Table: `oauth_clients`

Registry of OAuth 2.0 / OIDC clients permitted to initiate authorization flows and request or revoke tokens.

- **Migration(s)**: `src/IdentityService.Infrastructure/Migrations/003_CreateOAuthTables.sql`
- **Repository**: `src/IdentityService.Infrastructure/Repositories/PostgresOAuthClientRepository.cs`

## Columns

| Column | Type | Nullable | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `client_id` | `TEXT` | No | — | Primary key; unique OAuth 2.0 client identifier |
| `client_name` | `TEXT` | No | `''` | Human-readable client display name (returned by `GET /oauth/authorize` prompt) |
| `client_secret_hash` | `TEXT` | Yes | `NULL` | Lowercase hex SHA-256 hash of `client_secret` (must be `NULL` for public clients, non-blank for confidential clients) |
| `redirect_uris` | `TEXT[]` | No | `'{}'` | Exact allowlisted redirect URIs (matched with ordinal equality, no wildcards) |
| `allowed_grant_types` | `TEXT[]` | No | `'{}'` | Permitted grant types (e.g., `authorization_code`, `refresh_token`, `client_credentials`) |
| `allowed_scopes` | `TEXT[]` | No | `'{}'` | Permitted scopes (e.g., `openid`, `profile`, `email`, `offline_access`) |
| `is_confidential` | `BOOLEAN` | No | `FALSE` | `TRUE` for server-side confidential clients; `FALSE` for public SPA/mobile clients |
| `is_active` | `BOOLEAN` | No | `TRUE` | Soft enable/disable flag checked on every authorize and token request |
| `created_at` | `TIMESTAMPTZ` | No | `NOW()` | Creation timestamp |
| `updated_at` | `TIMESTAMPTZ` | No | `NOW()` | Last update timestamp |

## Constraints & Foreign Keys

| Name | Type | Definition |
| :--- | :--- | :--- |
| `pk_oauth_clients` | Primary Key | `PRIMARY KEY (client_id)` |
| `ck_oauth_clients_confidential_secret` | Check | `(is_confidential = FALSE AND client_secret_hash IS NULL) OR (is_confidential = TRUE AND client_secret_hash IS NOT NULL AND LENGTH(TRIM(client_secret_hash)) > 0)` |

No outbound foreign keys. Referenced by:
- `oauth_authorization_codes.client_id` (`ON DELETE CASCADE`)
- `oauth_refresh_tokens.client_id` (`ON DELETE CASCADE`)

## Indexes

| Name | Type | Columns | Notes |
| :--- | :--- | :--- | :--- |
| `pk_oauth_clients` | Unique (PK) | `(client_id)` | Created automatically by primary key |

## Functions & Procedures Involved

- **PostgreSQL functions/procedures**: None (uses built-in `NOW()`, `LENGTH()`, `TRIM()`).
- **Repository operations** (`PostgresOAuthClientRepository`):
  - `GetByClientIdAsync(clientId)` — fetches a single client by trimmed `client_id`.
  - `CreateAsync(client)` — inserts a new client record.

## Notes

- Deleting a client cascades and deletes all its associated rows in `oauth_authorization_codes` and `oauth_refresh_tokens`.
- Client secrets are verified in constant time via `OAuthCryptoHelper.VerifyHash` (`SHA-256` + `CryptographicOperations.FixedTimeEquals`).
- Public clients (`is_confidential = FALSE`) cannot use the `client_credentials` grant type.
