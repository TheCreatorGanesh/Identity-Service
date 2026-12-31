# Database Schema Documentation

PostgreSQL database documentation for `Identity-Service`. Schema tables and seed data are managed by embedded SQL migrations executed at startup by `PostgresMigrationRunner` (`src/IdentityService.Infrastructure/Migrations/`).

## Database Initialization

- **Timezone**: Set to `UTC` (`infra/database/init.sql`)
- **Extensions**: `uuid-ossp`, `pgcrypto` (used for `gen_random_uuid()`)

## Entity Relationship Diagram

```mermaid
erDiagram
    users ||--o{ oauth_authorization_codes : "user_id -> aggregateid"
    users ||--o{ oauth_refresh_tokens : "user_id -> aggregateid"
    oauth_clients ||--o{ oauth_authorization_codes : "client_id -> client_id"
    oauth_clients ||--o{ oauth_refresh_tokens : "client_id -> client_id"
    oauth_refresh_tokens ||--o| oauth_refresh_tokens : "replaced_by_token_id -> id"
```

## Tables

| Table | Purpose | Migration |
| :--- | :--- | :--- |
| [`users`](tables/users.md) | Provisioned user records and login/password-reset metadata | `001_CreateUsersTable.sql`, `002_SeedDefaultUser.sql` |
| [`oauth_clients`](tables/oauth_clients.md) | Registered OAuth 2.0 public and confidential clients | `003_CreateOAuthTables.sql` |
| [`oauth_authorization_codes`](tables/oauth_authorization_codes.md) | Single-use OAuth 2.0 authorization codes with PKCE challenges | `003_CreateOAuthTables.sql` |
| [`oauth_refresh_tokens`](tables/oauth_refresh_tokens.md) | Hashed, rotatable, and revocable OAuth 2.0 refresh tokens | `003_CreateOAuthTables.sql` |
| [`schema_migrations`](tables/schema_migrations.md) | Tracks applied embedded SQL migrations | `PostgresMigrationRunner.cs` |

## Functions & Stored Procedures

No custom PostgreSQL functions, triggers, or stored procedures are defined in this repository. All business logic, atomic code consumption, and refresh token rotation transactions are implemented in the .NET repository classes using parameterized SQL.
