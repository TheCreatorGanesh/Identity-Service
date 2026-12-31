# Identity Service (Authentication & User Session Engine)

Decoupled, configuration-driven Authentication & Identity Service built with **.NET 10.0**, Clean Architecture, and provider-agnostic identity abstractions.

---

## 🏗️ Architecture Overview

The Identity Service isolates all external identity provider communications behind an abstraction (`IExternalIdentityProvider`). Business logic, user role lookups against the PostgreSQL database, and ASP.NET Core JWT minting are independent of any specific authentication vendor.

```mermaid
graph TD
    Client["Client / UI / Consumer"]

    subgraph API ["IdentityService.API"]
        Controller["AuthController<br/>(api/v1/auth/*)"]
        OpenApi["OpenAPI + Scalar UI (DeepSpace)"]
        Health["/health Endpoint"]
    end

    subgraph App ["IdentityService.Application"]
        AuthSvc["IAuthService / AuthService<br/>(Business Orchestration)"]
        JwtGen["IJwtTokenGenerator<br/>(ASP.NET Core JWT Minting)"]
    end

    subgraph Core ["IdentityService.Core"]
        IIdP["«interface» IExternalIdentityProvider"]
        FirebaseIdP["FirebaseIdentityProvider<br/>(Typed HttpClient + REST API)"]
        StubIdP["LocalStubIdentityProvider<br/>(In-Memory Testing)"]
        IUserRepo["«interface» IIdentityUserRepository"]
        DTOs["DTOs & Enums"]
    end

    subgraph Infra ["IdentityService.Infrastructure (DB & Persistence Only)"]
        PGRepo["PostgresIdentityUserRepository<br/>(Queries users table by Email)"]
    end

    subgraph External ["External Services"]
        FirebaseAuth["Firebase Auth REST API<br/>(Google Identity Toolkit v1)"]
        Postgres[("PostgreSQL DB<br/>users table")]
    end

    Client -->|HTTP POST| Controller
    Controller --> AuthSvc
    AuthSvc --> IIdP
    AuthSvc --> IUserRepo
    AuthSvc --> JwtGen

    IIdP -.->|Implemented by| FirebaseIdP
    IIdP -.->|Implemented by| StubIdP
    IUserRepo -.->|Implemented by| PGRepo

    FirebaseIdP --> FirebaseAuth
    PGRepo --> Postgres
```

---

## 🚀 Key Features

1. **Provider-Agnostic Abstraction (`IExternalIdentityProvider`)**:
   - `AuthenticateAsync(email, password)`
   - `SendPasswordResetAsync(email)`
   - `ConfirmPasswordResetAsync(resetCode, newPassword)`
   - `ChangePasswordAsync(email, currentPassword, newPassword)`
   - Normalized `AuthFailureReason` enums (`InvalidCredentials`, `UserDisabled`, `TooManyAttempts`, `InvalidOrExpiredResetCode`, `WeakPassword`, `RequiresRecentLogin`, `ProviderUnavailable`).

2. **Firebase Auth REST Implementation (`FirebaseIdentityProvider`)**:
   - Direct HTTP calls to Google Identity Toolkit v1 REST APIs (no frontend Firebase SDK required).
   - Re-authentication handshake for safe, verified password changes.
   - Anti-enumeration protection: `EMAIL_NOT_FOUND` on password reset returns generic success.

3. **Config-Driven Provider Switching**:
   - Set `"IdentityProvider:ActiveProvider": "Firebase"` or `"LocalStub"` in `appsettings.json` or environment variables.
   - `LocalStubIdentityProvider` provides zero-network, local test accounts (`test@rest.com` / `Password123!`).

4. **Identity Database Role Lookup & JWT Minting**:
   - Queries the PostgreSQL `users` table by lowercase email.
   - Mints ASP.NET Core JWTs containing standard and application claims: `sub`, `email`, `name`, `employeeId`, `ClaimTypes.Role`, and `"userrole"`.

5. **API Versioning**:
   - Enforces `/api/v1/auth/*` versioned routes across all endpoints.

---

## 🔐 OAuth 2.0 / OIDC Architecture & Roadmap

`Identity-Service` never stores user passwords. It delegates credential verification to the configured `IExternalIdentityProvider` (e.g., Firebase, Microsoft Entra ID, AWS Cognito, or `LocalStub`), resolves internal user roles from PostgreSQL, and mints JWT Bearer tokens for downstream services.

Currently, authentication is exposed via custom REST endpoints (`/api/v1/auth/*`). To become fully **OAuth 2.0 / OIDC compliant** while keeping external IdP delegation, the planned roadmap (tracked under Jira Epic `IS-12`) evolves `Identity-Service` into an **OAuth 2.0 Authorization Server / Identity Broker**:

- **Client Registry & Persistence (`IS-14`)** *(Done)*: Store OAuth 2.0 clients, single-use authorization codes (with PKCE challenges), and rotatable/revocable refresh tokens.
- **Authorization Endpoint with PKCE (`IS-17`)** *(Done)*: `GET/POST /oauth/authorize` (RFC 6749 + RFC 7636 `S256` PKCE), delegating user authentication to `IExternalIdentityProvider`.
- **Token & Revocation Endpoints (`IS-16`)** *(Done)*: `POST /oauth/token` (`authorization_code`, `refresh_token` rotation, `client_credentials`) and `POST /oauth/revoke` (RFC 7009).
- **Discovery, JWKS & UserInfo (`IS-13`)** *(Done)*: Asymmetric JWT signing (`RS256`/`ES256`), `/.well-known/openid-configuration`, `/.well-known/jwks.json`, and `/oauth/userinfo` so resource servers can validate tokens without sharing symmetric secrets.
- **Verification & Migration (`IS-15`)**: Expanded integration tests, OpenAPI/Swagger/Scalar updates, and a migration path from `/api/v1/auth/login` — see [docs/oauth2-migration-guide.md](docs/oauth2-migration-guide.md).

For a concise reference of all business rules, validation order, token lifetimes, and security invariants (for engineers and AI agents), see [docs/business-logic.md](docs/business-logic.md).
For per-table PostgreSQL schema documentation (columns, constraints, indexes, foreign keys, and repository queries), see [docs/database/README.md](docs/database/README.md).

---

## 🛠️ Endpoints

| Route                                     | Method      | Authorization | Description                                                                                 |
| :---------------------------------------- | :---------- | :------------ | :------------------------------------------------------------------------------------------ |
| `/.well-known/openid-configuration`       | `GET`       | Public        | OIDC Discovery 1.0 metadata document                                                        |
| `/.well-known/oauth-authorization-server` | `GET`       | Public        | RFC 8414 OAuth 2.0 Authorization Server metadata                                            |
| `/.well-known/jwks.json`                  | `GET`       | Public        | RFC 7517 JSON Web Key Set for asymmetric token validation                                   |
| `/oauth/authorize`                        | `GET`/`POST`| Public        | OAuth 2.0 Authorization Endpoint with S256 PKCE                                             |
| `/oauth/authorize/deny`                   | `POST`      | Public        | Explicit authorization denial returning `access_denied`                                     |
| `/oauth/token`                            | `POST`      | Public/Client | OAuth 2.0 Token Endpoint (`authorization_code`, `refresh_token`, `client_credentials`)      |
| `/oauth/revoke`                           | `POST`      | Public/Client | RFC 7009 Token Revocation Endpoint                                                          |
| `/oauth/userinfo`                         | `GET`       | `[Authorize]` | OIDC UserInfo Endpoint returning authenticated user claims                                  |
| `/api/v1/auth/login`                      | `POST`      | Public        | **Deprecated** — see [Migration Guide](docs/oauth2-migration-guide.md)                      |
| `/api/v1/auth/forgot-password`            | `POST`      | Public        | Dispatches reset email; always returns generic 200 OK                                       |
| `/api/v1/auth/reset-password`             | `POST`      | Public        | Confirms reset using resetCode / out-of-band token                                          |
| `/api/v1/auth/change-password`            | `POST`      | `[Authorize]` | Updates password; reads email strictly from JWT claims                                      |
| `/api/v1/auth/logout`                     | `POST`      | `[Authorize]` | Legacy logout; prefer `POST /oauth/revoke` for refresh token revocation                     |
| `/health`                                 | `GET`       | Public        | Health check verifying DB and Identity Provider status                                      |

---

## 🧪 Running Tests & Build

```bash
# Build the solution
dotnet build IdentityService.slnx

# Run unit tests (42 test cases)
dotnet test tests/IdentityService.UnitTests/IdentityService.UnitTests.csproj
```

---

## 🧹 Code Formatting & Pre-Commit Hook

This repository uses [Husky.Net](https://alirezanet.github.io/Husky.Net/) and [Gitleaks](https://github.com/gitleaks/gitleaks) to automatically scan staged changes for secrets and run `dotnet format` on staged `.cs` files before committing.

1. Install Gitleaks (required for pre-commit secret scanning):

   ```bash
   brew install gitleaks
   ```

2. Install the local .NET tools and Git hooks:

   ```bash
   dotnet tool restore && dotnet husky install
   ```

---

## 🐳 Docker Orchestration

```bash
# Start full containerized stack (Auth API on port 8081, PostgreSQL on 5432)
docker compose -f docker/docker-compose.yml up -d

# Start only PostgreSQL in Docker for local API debugging
docker compose -f docker/docker-compose.local.yml up -d
```

---

## ⚙️ CI/CD & GitHub Repository Variables

All GitHub Actions workflows read their configuration from **GitHub Repository Variables** (`${{ vars.* }}`). See [.github/README.md](.github/README.md) for the full list of required variables and setup commands.
