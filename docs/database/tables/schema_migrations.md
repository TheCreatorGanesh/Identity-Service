# Table: `schema_migrations`

Internal bookkeeping table created and managed by `PostgresMigrationRunner` to ensure each embedded SQL migration script is applied exactly once.

- **Created by**: `src/IdentityService.Infrastructure/Migrations/PostgresMigrationRunner.cs` (`EnsureMigrationTableAsync`)

## Columns

| Column | Type | Nullable | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `version` | `VARCHAR(255)` | No | — | Primary key; embedded migration filename (e.g., `001_CreateUsersTable.sql`) |
| `applied_at` | `TIMESTAMPTZ` | No | `NOW()` | Timestamp when the migration transaction committed |

## Constraints & Foreign Keys

| Name | Type | Definition |
| :--- | :--- | :--- |
| Primary Key | Primary Key | `PRIMARY KEY (version)` (auto-named `schema_migrations_pkey`) |

No foreign keys or check constraints.

## Indexes

| Name | Type | Columns | Notes |
| :--- | :--- | :--- | :--- |
| `schema_migrations_pkey` | Unique (PK) | `(version)` | Created automatically by primary key |

## Functions & Procedures Involved

- **PostgreSQL functions/procedures**: None (uses built-in `NOW()`).
- **Runner operations** (`PostgresMigrationRunner`):
  - `EnsureMigrationTableAsync()` — runs `CREATE TABLE IF NOT EXISTS schema_migrations (...)` on startup.
  - `GetAppliedVersionsAsync()` — reads all applied `version` strings into a `HashSet<string>`.
  - `ApplyMigrationsAsync()` — executes each pending `*.sql` embedded resource in ordinal order inside its own database transaction, inserting `version` into `schema_migrations` before committing (rolling back on error).
