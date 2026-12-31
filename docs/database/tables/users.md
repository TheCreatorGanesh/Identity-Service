# Table: `users`

Stores provisioned internal user records queried after external identity provider (`IExternalIdentityProvider`) authentication. Passwords are **never** stored in this table.

- **Migration(s)**: `src/IdentityService.Infrastructure/Migrations/001_CreateUsersTable.sql`, `002_SeedDefaultUser.sql`
- **Repository**: `src/IdentityService.Infrastructure/Repositories/PostgresIdentityUserRepository.cs`

## Columns

| Column | Type | Nullable | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `aggregateid` | `VARCHAR(128)` | No | — | Primary key; external/domain aggregate identifier used as the JWT `sub` claim |
| `createdtime` | `TIMESTAMPTZ` | No | — | Record creation timestamp (UTC) |
| `updatedtime` | `TIMESTAMPTZ` | No | — | Record last-update timestamp (UTC) |
| `createdby` | `VARCHAR(128)` | No | `'system'` | Creator identifier |
| `updatedby` | `VARCHAR(128)` | No | `'system'` | Last updater identifier |
| `lastaggregatesequencenumber` | `INT` | No | `1` | Event/aggregate sequence version |
| `username` | `VARCHAR(128)` | No | — | Unique username (mapped to `preferred_username` claim) |
| `name` | `VARCHAR(256)` | No | — | Display name (mapped to `name` claim) |
| `email` | `VARCHAR(256)` | No | — | Email address (matched case-insensitively during lookup) |
| `phone` | `VARCHAR(128)` | No | — | Phone number |
| `lastpasswordreset` | `VARCHAR(128)` | No | `''` | Formatted date string of the last password reset (e.g., `'Jun 15, 2026'`) |
| `twofactorenabled` | `BOOLEAN` | No | `FALSE` | Whether two-factor authentication is enabled |
| `lastlogin` | `TIMESTAMPTZ` | Yes | `NULL` | Timestamp of the most recent successful legacy login |
| `lastloginip` | `VARCHAR(128)` | Yes | `NULL` | IP address of the most recent successful legacy login |
| `status` | `VARCHAR(50)` | No | `'Active'` | Account status string |

## Constraints & Foreign Keys

| Name | Type | Definition |
| :--- | :--- | :--- |
| `pk_users` | Primary Key | `PRIMARY KEY (aggregateid)` |

No outbound foreign keys. Referenced by:
- `oauth_authorization_codes.user_id` (`ON DELETE CASCADE`)
- `oauth_refresh_tokens.user_id` (`ON DELETE CASCADE`)

## Indexes

| Name | Type | Columns | Notes |
| :--- | :--- | :--- | :--- |
| `pk_users` | Unique (PK) | `(aggregateid)` | Created automatically by primary key |
| `ix_users_username` | Unique | `(username)` | Enforces unique usernames (case-sensitive) |

## Functions & Procedures Involved

- **PostgreSQL functions/procedures**: None.
- **Repository operations** (`PostgresIdentityUserRepository`):
  - `GetByNormalizedEmailAsync(normalizedEmail)` — queries `WHERE LOWER(email) = @Email OR LOWER(username) = @Email LIMIT 1`.
  - `GetByAggregateIdAsync(aggregateId)` — queries `WHERE aggregateid = @AggregateId LIMIT 1`.
  - `RecordLoginAsync(aggregateId, loginTime, ipAddress)` — updates `lastlogin` and `lastloginip` (errors logged and swallowed so login is not blocked).
  - `UpdatePasswordResetTimestampAsync(aggregateId, timestampFormatted)` — updates `lastpasswordreset` (errors logged and swallowed).

## Seed Data & Notes

- `002_SeedDefaultUser.sql` seeds a default user (`aggregateid = 'staff-default-001'`, `username = 'test@rest.com'`, `email = 'test@rest.com'`, `name = 'System Admin'`, `status = 'Active'`) using `ON CONFLICT (aggregateid) DO NOTHING`.
- Note: `status` is present in the schema, though `PostgresIdentityUserRepository` does not currently filter on it; account disabling is enforced by `IExternalIdentityProvider` returning `AuthFailureReason.UserDisabled`.
