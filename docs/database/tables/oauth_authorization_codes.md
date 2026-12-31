# Table: `oauth_authorization_codes`

Stores short-lived, single-use OAuth 2.0 authorization codes issued by `/oauth/authorize` and consumed atomically by `POST /oauth/token` (`grant_type=authorization_code`).

- **Migration(s)**: `src/IdentityService.Infrastructure/Migrations/003_CreateOAuthTables.sql`
- **Repository**: `src/IdentityService.Infrastructure/Repositories/PostgresOAuthAuthorizationCodeRepository.cs`

## Columns

| Column | Type | Nullable | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `code` | `TEXT` | No | — | Primary key; 256-bit random base64url authorization code |
| `client_id` | `TEXT` | No | — | FK to `oauth_clients(client_id)` identifying the requesting client |
| `user_id` | `TEXT` | No | — | FK to `users(aggregateid)` identifying the authenticated user |
| `redirect_uri` | `TEXT` | No | — | Exact redirect URI used during `/oauth/authorize` (must match `/oauth/token` exchange) |
| `scopes` | `TEXT[]` | No | `'{}'` | Resolved scopes granted for this authorization code |
| `code_challenge` | `TEXT` | No | — | PKCE code challenge (43–128 base64url characters) |
| `code_challenge_method` | `TEXT` | No | `'S256'` | PKCE challenge method (`S256` or `plain` allowed by DB constraint; application layer enforces `S256` only) |
| `expires_at` | `TIMESTAMPTZ` | No | — | Expiration timestamp (`created_at + 5 minutes` in `OAuthAuthorizationService`) |
| `consumed_at` | `TIMESTAMPTZ` | Yes | `NULL` | Timestamp when the code was atomically exchanged (`NULL` = unused) |
| `created_at` | `TIMESTAMPTZ` | No | `NOW()` | Creation timestamp |

## Constraints & Foreign Keys

| Name | Type | Definition |
| :--- | :--- | :--- |
| `pk_oauth_authorization_codes` | Primary Key | `PRIMARY KEY (code)` |
| `fk_oauth_authorization_codes_client` | Foreign Key | `FOREIGN KEY (client_id) REFERENCES oauth_clients (client_id) ON DELETE CASCADE` |
| `fk_oauth_authorization_codes_user` | Foreign Key | `FOREIGN KEY (user_id) REFERENCES users (aggregateid) ON DELETE CASCADE` |
| `ck_oauth_authorization_codes_challenge_method` | Check | `code_challenge_method IN ('S256', 'plain')` |

## Indexes

| Name | Type | Columns | Notes |
| :--- | :--- | :--- | :--- |
| `pk_oauth_authorization_codes` | Unique (PK) | `(code)` | Created automatically by primary key |
| `ix_oauth_authorization_codes_client_id` | B-tree | `(client_id)` | Supports FK lookups and cascades |
| `ix_oauth_authorization_codes_user_id` | B-tree | `(user_id)` | Supports FK lookups and cascades |
| `ix_oauth_authorization_codes_expires_at` | B-tree | `(expires_at)` | Supports expiry checks and periodic cleanup queries |

## Functions & Procedures Involved

- **PostgreSQL functions/procedures**: None (uses built-in `NOW()`).
- **Repository operations** (`PostgresOAuthAuthorizationCodeRepository`):
  - `CreateAsync(authorizationCode)` — inserts a new authorization code.
  - `ConsumeAsync(code)` — **atomic single-use consumption** using:
    ```sql
    UPDATE oauth_authorization_codes
    SET consumed_at = NOW()
    WHERE code = @Code
      AND consumed_at IS NULL
      AND expires_at > NOW()
    RETURNING ...;
    ```
    Prevents replay and race conditions: only one concurrent caller can successfully consume a given code.

## Notes

- Even though the DB check constraint allows `'plain'`, `OAuthAuthorizationService` and `OAuthTokenService` strictly reject anything other than `'S256'`.
- Because `ConsumeAsync` marks the code as consumed before `client_id`, `redirect_uri`, and PKCE checks run in `OAuthTokenService`, a failed token exchange attempt invalidates the code (requiring re-authorization).
