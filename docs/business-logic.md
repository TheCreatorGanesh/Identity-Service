# Identity-Service Business Logic & Rules Reference

This document summarizes the core business rules, security invariants, token lifetimes, validation order, and error mappings implemented across `Identity-Service`. It is designed to give engineers and AI agents fast, accurate context without needing to trace every service manually.

---

## 1. Architecture & Core Invariants

1. **Zero Password Storage**: `Identity-Service` never stores or hashes user passwords. Credential verification, password reset, and password change are always delegated to `IExternalIdentityProvider` (`Firebase` or `LocalStub`).
2. **Database-Backed Provisioning**: Authenticating with the external IdP is **not** sufficient on its own. A matching user record must also exist in PostgreSQL (`users` table, looked up by normalized lowercase email).
3. **Asymmetric Signing Only**: JWTs are signed with `RS256` (default, 2048-bit RSA) or `ES256` (NIST P-256) via `AsymmetricSigningKeyProvider`. Public keys are exposed at `GET /.well-known/jwks.json`.
   - Private key resolution order: `Jwt:PrivateKeyPem` (with escaped `\n` unescaped) → `Jwt:PrivateKeyPath` (throws `FileNotFoundException` if missing) → ephemeral in-memory key pair generated on startup.
   - `kid` resolution order: `Jwt:KeyId` → first 16 bytes of SHA-256 of the SubjectPublicKeyInfo, base64url-encoded.
4. **Hashed OAuth Secrets & Refresh Tokens**: Plaintext client secrets and refresh tokens are never persisted. Both are hashed with lowercase hex SHA-256 (`OAuthCryptoHelper.HashSecretOrToken`) and compared in constant time via `CryptographicOperations.FixedTimeEquals`.
5. **Configuration Validation**: `Jwt:Issuer` is required; reading it when null or whitespace throws `InvalidOperationException`.

---

## 2. Legacy Authentication Flows (`AuthService`)

Source: `src/IdentityService.Application/Services/AuthService.cs`

### Login (`POST /api/v1/auth/login` — **Deprecated**)
1. Delegates credential verification to `IExternalIdentityProvider.AuthenticateAsync(email, password)`. On failure, returns the mapped `AuthFailureReason`:
   - `UserDisabled` → `403 Forbidden`
   - `TooManyAttempts` → `429 Too Many Requests`
   - `ProviderUnavailable` → `503 Service Unavailable`
   - All others → `401 Unauthorized`
2. Looks up user in PostgreSQL by normalized lowercase email (`authResult.Email ?? request.Email`). If missing, returns `401 InvalidCredentials` (`"User account is not registered in the system."`).
3. Mints a JWT via `JwtTokenGenerator.GenerateToken(user, rememberMe)`:
   - Lifetime: **1 hour** (default) or **168 hours / 7 days** (`rememberMe = true`).
   - Audience: `Jwt:Audience`.
4. Fires-and-forgets `_userRepository.RecordLoginAsync(user.AggregateId, loginTime, ipAddress)` (non-blocking audit update).

### Forgot Password (`POST /api/v1/auth/forgot-password`)
- Calls `IExternalIdentityProvider.SendPasswordResetAsync(email)` inside a `try/catch` that logs unexpected errors.
- **Anti-enumeration rule**: Always returns `200 OK` with a generic message regardless of whether the email exists or dispatch succeeded.

### Reset Password (`POST /api/v1/auth/reset-password`)
- Calls `IExternalIdentityProvider.ConfirmPasswordResetAsync(resetCode, newPassword)`.
- On failure, returns `400 Bad Request`.
- On success, if `resetResult.Email ?? request.EmailOrStaffId` resolves to a user in PostgreSQL, updates the password reset audit timestamp formatted as `"MMM dd, yyyy"`.

### Change Password (`POST /api/v1/auth/change-password`, `[Authorize]`)
- Reads the user's email **strictly from the validated JWT claims** (`ClaimTypes.Email` → `"email"` → `User.Identity.Name`). Never trusts email from the request body.
- Calls `IExternalIdentityProvider.ChangePasswordAsync(email, currentPassword, newPassword)`.
- Error mapping:
  - `InvalidCredentials` → `400 Bad Request`
  - `RequiresRecentLogin` → `401 Unauthorized`
  - All others → `400 Bad Request`
- On success, updates the password reset audit timestamp (`"MMM dd, yyyy"`) if the user exists in PostgreSQL.

### Logout (`POST /api/v1/auth/logout`, `[Authorize]`)
- Legacy no-op returning `200 OK`. Clients should migrate to `POST /oauth/revoke` to revoke refresh tokens.

---

## 3. OAuth 2.0 Authorization Endpoint (`OAuthAuthorizationService`)

Source: `src/IdentityService.Application/Services/OAuthAuthorizationService.cs`

Endpoints: `GET /oauth/authorize`, `POST /oauth/authorize`, `POST /oauth/authorize/deny`

### Strict Validation Order (RFC 6749 §4.1.2.1)

1. **Client & Redirect URI (NEVER redirect on failure → direct `400 Bad Request`)**:
   - `client_id` must be non-empty (`invalid_request`).
   - Client must exist and have `IsActive == true` (`unauthorized_client`).
   - `redirect_uri` must be non-empty (`invalid_request`).
   - `redirect_uri` must match a registered URI using **exact ordinal comparison** (`StringComparison.Ordinal`, no wildcards or prefix matching) and be an absolute URI (`invalid_request`).
2. **Grant & Response Type (verified redirect URI → `302` redirect with error + `state`)**:
   - Client's `AllowedGrantTypes` must contain `"authorization_code"` (`unauthorized_client`).
   - `response_type` must be present (`invalid_request`) and equal `"code"` (`unsupported_response_type`).
3. **Mandatory PKCE (RFC 7636 `S256` only)**:
   - `code_challenge` must be present and 43–128 characters from `[A-Za-z0-9-_]` (`invalid_request`).
   - `code_challenge_method` must equal `"S256"` (`invalid_request`; `plain` is rejected).
4. **Scopes**:
   - If `scope` is omitted/blank, defaults to `client.AllowedScopes`.
   - If provided (space-delimited), every requested scope must exist in `client.AllowedScopes` (`invalid_scope`).

### Outcomes
- **`GET /oauth/authorize`**:
  - Unauthenticated caller → `200 OK` with `OAuthAuthorizePromptResponse` (client metadata, resolved scopes, PKCE params, state).
  - Authenticated caller → looks up user in DB; if missing, redirects with `access_denied`; otherwise issues a single-use authorization code.
- **`POST /oauth/authorize`**:
  - Accepts `application/x-www-form-urlencoded` or `application/json`.
  - Missing email or password → `401 InvalidCredentials` (direct response).
  - IdP failure mapping:
    - `UserDisabled` → `302` redirect with `access_denied`.
    - `ProviderUnavailable` → `503 Service Unavailable` with `server_error`.
    - All others → `401` with `AuthFailureReason` (direct response).
  - User authenticated via IdP but missing from PostgreSQL → `302` redirect with `access_denied`.
  - Success → issues a **single-use** authorization code (256-bit random base64url, **5-minute TTL**) and redirects with `?code=...&state=...` (preserving any fragment on `redirect_uri`).
- **`POST /oauth/authorize/deny`**:
  - Runs the full validation order above (including `scope`, `code_challenge`, and `code_challenge_method=S256`), then redirects with `error=access_denied` and preserves `state`.

---

## 4. OAuth 2.0 Token Endpoint (`OAuthTokenService`)

Source: `src/IdentityService.Application/Services/OAuthTokenService.cs`

Endpoint: `POST /oauth/token`
- **Content-Type Rule**: Must be `application/x-www-form-urlencoded`; otherwise returns `400 invalid_request` (never `415`).
- **Response Caching**: Successful `200 OK` responses always set `Cache-Control: no-store` and `Pragma: no-cache`.

### Client Authentication Rules
- Supports `client_secret_basic` (HTTP Basic header, URI-unescaped `client_id:client_secret`) and `client_secret_post` (form body).
- **Single method rule**: Using both Basic header and form `client_id`/`client_secret` in the same request returns `400 invalid_request`.
- Malformed Basic header returns `401 invalid_client` with `WWW-Authenticate: Basic realm="oauth"`.
- Unknown or inactive client returns `401 invalid_client`.
- Confidential clients (`IsConfidential == true`) must supply a matching `client_secret` verified in constant time against `ClientSecretHash`.
- Public clients (`IsConfidential == false`) authenticate by `client_id` alone.

### Grant Types

#### `authorization_code`
- Client must have `"authorization_code"` in `AllowedGrantTypes` (`400 unauthorized_client`).
- Requires `code`, `redirect_uri`, and `code_verifier` (`400 invalid_request`).
- Consumes the code atomically (`ConsumeAsync` — single-use). Invalid, expired, or reused code → `400 invalid_grant`.
- `codeRecord.ClientId` and `codeRecord.RedirectUri` must match exactly (`400 invalid_grant`).
- `code_challenge_method` must be `"S256"` and `code_verifier` (43–128 chars from `[A-Za-z0-9-._~]`) must pass constant-time SHA-256 verification (`400 invalid_grant`).
- User must still exist in PostgreSQL (`400 invalid_grant`).
- Issues:
  - `access_token` (1 hour TTL, audience `Jwt:Audience`).
  - `id_token` (1 hour TTL, audience `client_id`) **only if** `"openid"` is in granted scopes.
  - `refresh_token` (opaque 256-bit base64url, SHA-256 hashed in DB, **30-day TTL**) **only if** `"refresh_token"` is in `client.AllowedGrantTypes`.

#### `refresh_token`
- Client must have `"refresh_token"` in `AllowedGrantTypes` (`400 unauthorized_client`).
- Requires `refresh_token` (`400 invalid_request`).
- Unknown token or client mismatch → `400 invalid_grant`.
- **Reuse detection**: If `existingToken.RevokedAt != null`, **revokes all refresh tokens for `(UserId, ClientId)`** (`RevokeAllForUserAsync`) and returns `400 invalid_grant`.
- Expired token (`ExpiresAt <= UtcNow`) → `400 invalid_grant`.
- **Scope downscoping only**: If `scope` is provided, every requested scope must be a subset of `existingToken.Scopes` (`400 invalid_scope`).
- **Rotation**: Atomically marks old token revoked and links to a new replacement token (30-day TTL). If rotation fails due to a concurrent race, revokes the entire token chain for `(UserId, ClientId)` and returns `400 invalid_grant`.

#### `client_credentials`
- Public clients are rejected (`400 unauthorized_client`).
- Client must have `"client_credentials"` in `AllowedGrantTypes` (`400 unauthorized_client`).
- If `scope` is omitted, defaults to `client.AllowedScopes`; otherwise every requested scope must be in `client.AllowedScopes` (`400 invalid_scope`).
- Issues **only** `access_token` (1 hour TTL, `sub = client_id`, `client_id = client_id`, `jti`, optional `scope`). No `refresh_token` or `id_token`.

---

## 5. Token Revocation (`POST /oauth/revoke`, RFC 7009)

Source: `src/IdentityService.Application/Services/OAuthTokenService.cs`

- **Content-Type Rule**: Must be `application/x-www-form-urlencoded`; otherwise `400 invalid_request`.
- Client authentication is optional when calling with a public client's token, but if any client credentials (`Authorization`, `client_id`, `client_secret`) are provided, they are validated strictly.
- Requires `token` (`400 invalid_request`).
- **Token-scanning prevention (RFC 7009 §2.2)**:
  - Unknown, expired, or stateless access tokens return `200 OK`.
  - Attempting to revoke a token owned by a different client does **not** revoke it, logs a warning, and still returns `200 OK`.
- **Confidential client protection**: Revoking a token belonging to a confidential client without authenticating that client returns `401 invalid_client`.
- **Chain revocation**: If the revoked refresh token was already rotated (`ReplacedByTokenId != null`), revokes the entire refresh token chain for `(UserId, ClientId)`.

---

## 6. Token Claims & Lifetimes (`JwtTokenGenerator`)

Source: `src/IdentityService.Application/Services/JwtTokenGenerator.cs`

| Token Type | Lifetime | `aud` | Claims |
| :--- | :--- | :--- | :--- |
| Legacy Login JWT | `1h` (default) / `168h` (`rememberMe`) | `Jwt:Audience` | `sub`, `nameidentifier`, `name`, `email`, `name` (display), `preferred_username` |
| OAuth Access Token (User) | `1h` | `Jwt:Audience` | Same user claims + `client_id` + optional `scope` |
| OIDC ID Token | `1h` | `client_id` | `sub`, `iat`, `jti`; `email` if `email` scope; `name` & `preferred_username` if `profile` scope |
| Client Credentials Access Token | `1h` | `Jwt:Audience` | `sub` (`client_id`), `client_id`, `jti`, optional `scope` |
| Authorization Code | `5m` | — | Single-use opaque base64url (32 random bytes) |
| Refresh Token | `30d` | — | Opaque base64url (32 random bytes), stored as lowercase hex SHA-256 hash |

---

## 7. Discovery, JWKS, and UserInfo

- `GET /.well-known/openid-configuration` & `GET /.well-known/oauth-authorization-server` (`WellKnownController`):
  - Return identical metadata documents derived from `Jwt:Issuer`:
    - `response_types_supported`: `["code"]`
    - `grant_types_supported`: `["authorization_code", "refresh_token", "client_credentials"]`
    - `scopes_supported`: `["openid", "profile", "email", "offline_access"]`
    - `token_endpoint_auth_methods_supported`: `["client_secret_post", "client_secret_basic", "none"]`
    - `code_challenge_methods_supported`: `["S256"]`
    - `claims_supported`: `["sub", "email", "name", "preferred_username"]`
    - `id_token_signing_alg_values_supported`: `[signingKeyProvider.Algorithm]`
- `GET /.well-known/jwks.json`:
  - Returns the active public key (`kty`, `use: "sig"`, `alg`, `kid`, plus `n`/`e` for RSA or `crv`/`x`/`y` for EC).
- `GET /oauth/userinfo` (`[Authorize]`):
  - Requires a valid Bearer token with a `sub` (or `ClaimTypes.NameIdentifier`) claim; otherwise returns `401 invalid_token`.
  - Returns `sub`, `email`, `name`, and `preferred_username`.

---

## 8. OpenAPI & Deprecation Rules

Source: `src/IdentityService.API/OpenApi/OpenApiConfigurationExtensions.cs`

- Registers `BearerAuth` (HTTP JWT Bearer) and `OAuth2` (`authorizationCode` + `clientCredentials` flows pointing to `{Issuer}/oauth/authorize` and `{Issuer}/oauth/token`).
- Marks `POST /api/v1/auth/login` as `deprecated: true` with a reference to `docs/oauth2-migration-guide.md`.
- Attaches `BearerAuth` security requirements only to endpoints with `[Authorize]` and without `[AllowAnonymous]`.
- Swagger UI enables PKCE (`OAuthUsePkce()`); Scalar UI prefers `BearerAuth` and `OAuth2`.
