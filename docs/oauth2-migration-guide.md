# OAuth 2.0 / OIDC Migration & Legacy Login Deprecation Guide

This guide documents the deprecation timeline for `POST /api/v1/auth/login` and explains how clients and resource servers should migrate to the OAuth 2.0 / OpenID Connect (OIDC) endpoints implemented under Epic `IS-12`.

---

## Deprecation Summary

`POST /api/v1/auth/login` is **deprecated** and marked `deprecated: true` in the OpenAPI specification (`/openapi/v1.json`, Swagger UI, and Scalar UI).

All new integrations must use the standards-compliant OAuth 2.0 / OIDC endpoints instead of calling the legacy login endpoint directly.

---

## Deprecation Timeline

| Phase | Target Window | Status | Action Required |
| :--- | :--- | :--- | :--- |
| **Phase 1 — Standards GA** | `v1.x` (Current) | **Active** | OAuth 2.0 / OIDC endpoints (`/oauth/*`, `/.well-known/*`) are live alongside `/api/v1/auth/login`. OpenAPI marks legacy login as deprecated. |
| **Phase 2 — Client Migration** | Q1 2027 | Planned | Migrate web/mobile UIs to Authorization Code + PKCE (`S256`), backend services to Client Credentials, and APIs to JWKS verification. |
| **Phase 3 — Soft Sunset** | Q2 2027 | Planned | Emit `Deprecation` / `Sunset` HTTP response headers and structured telemetry warnings on calls to `POST /api/v1/auth/login`. Block new client onboarding onto the legacy route. |
| **Phase 4 — Removal** | `v2.0` (Q3 2027) | Planned | Remove `POST /api/v1/auth/login` once telemetry confirms zero active callers. |

---

## Endpoint Mapping

| Legacy Endpoint | Replacement | Notes |
| :--- | :--- | :--- |
| `POST /api/v1/auth/login` | `GET/POST /oauth/authorize` + `POST /oauth/token` | User sign-in via Authorization Code + PKCE (`S256`) |
| `POST /api/v1/auth/login` (service accounts) | `POST /oauth/token` (`grant_type=client_credentials`) | Machine-to-machine authentication for confidential clients |
| `POST /api/v1/auth/logout` | `POST /oauth/revoke` | Revokes refresh tokens (and invalidates rotated token chains) per RFC 7009 |
| Shared symmetric JWT secret | `GET /.well-known/jwks.json` | Asymmetric public key verification (`RS256` / `ES256`) via `kid` |
| Static endpoint configuration | `GET /.well-known/openid-configuration` | Dynamic OIDC Discovery 1.0 (also at `/.well-known/oauth-authorization-server`) |
| Decoding user profile from login response | `GET /oauth/userinfo` | Returns `sub`, `email`, `name`, `preferred_username` for a valid Bearer token |

---

## Migration Guides

### 1. Public Clients (SPA / Mobile / Desktop) — Authorization Code + PKCE (`S256`)

1. **Register a public client** in `oauth_clients` with:
   - `is_confidential = false`
   - `allowed_grant_types = ["authorization_code", "refresh_token"]`
   - Exact `redirect_uris` (no wildcards).
   - `allowed_scopes` (e.g., `["openid", "profile", "email", "offline_access"]`).

2. **Generate PKCE parameters** per authorization request:
   - `code_verifier`: 43–128 character cryptographically random URL-safe string.
   - `code_challenge`: `BASE64URL(SHA256(ASCII(code_verifier)))`.
   - `code_challenge_method`: `S256` (plain is rejected).

3. **Initiate authorization (`GET /oauth/authorize`)**:
   ```http
   GET /oauth/authorize?response_type=code&client_id=<client_id>&redirect_uri=<encoded_uri>&scope=openid%20profile%20email&state=<csrf_state>&code_challenge=<challenge>&code_challenge_method=S256
   ```
   Returns `200 OK` with an `OAuthAuthorizePromptResponse` describing the client and requested scopes.

4. **Submit user credentials (`POST /oauth/authorize`)** (form-urlencoded or JSON):
   ```http
   POST /oauth/authorize
   Content-Type: application/x-www-form-urlencoded

   response_type=code&client_id=<client_id>&redirect_uri=<encoded_uri>&scope=openid%20profile%20email&state=<csrf_state>&code_challenge=<challenge>&code_challenge_method=S256&email=<email>&password=<password>
   ```
   On success, responds with `302 Found` to `<redirect_uri>?code=<single_use_code>&state=<csrf_state>`.
   To deny authorization, send the same parameters (without credentials) to `POST /oauth/authorize/deny`, which redirects with `error=access_denied`.

5. **Exchange the authorization code (`POST /oauth/token`)**:
   ```http
   POST /oauth/token
   Content-Type: application/x-www-form-urlencoded

   grant_type=authorization_code&client_id=<client_id>&code=<single_use_code>&redirect_uri=<encoded_uri>&code_verifier=<code_verifier>
   ```
   Response (`200 OK`, `Cache-Control: no-store`):
   ```json
   {
     "token_type": "Bearer",
     "access_token": "<jwt>",
     "expires_in": 3600,
     "refresh_token": "<opaque_token>",
     "id_token": "<jwt>",
     "scope": "openid profile email"
   }
   ```

6. **Rotate refresh tokens**:
   ```http
   POST /oauth/token
   Content-Type: application/x-www-form-urlencoded

   grant_type=refresh_token&client_id=<client_id>&refresh_token=<current_refresh_token>
   ```
   Each refresh issues a new refresh token and revokes the previous one. Reusing a previously rotated refresh token is treated as potential token theft and **revokes the entire token chain** for that grant.

---

### 2. Confidential Clients (Backend Services) — Client Credentials

1. **Register a confidential client** in `oauth_clients` with:
   - `is_confidential = true`
   - `client_secret_hash` stored as a SHA-256 hash (`OAuthCryptoHelper.HashSecretOrToken`).
   - `allowed_grant_types = ["client_credentials"]`.
   - `allowed_scopes` scoped to what the service requires.

2. **Request an access token** using HTTP Basic auth (`client_secret_basic`, recommended) or form body (`client_secret_post`):
   ```http
   POST /oauth/token
   Authorization: Basic <base64(client_id:client_secret)>
   Content-Type: application/x-www-form-urlencoded

   grant_type=client_credentials&scope=openid
   ```
   No `refresh_token` or `id_token` is issued for `client_credentials`; request a new access token before expiration.

---

### 3. Resource Servers / Downstream APIs — JWKS Validation

Stop configuring a shared symmetric signing secret (`Jwt:SecretKey`) in downstream APIs. Instead:

1. Configure your JWT Bearer middleware with the `Authority` set to the `Identity-Service` issuer URL (matching `/.well-known/openid-configuration`).
2. Your JWT middleware will automatically fetch and cache the public keys from `/.well-known/jwks.json` and validate token signatures by matching the JWT header's `kid`.
3. Validate `iss` (issuer), `aud` (audience), `exp` (lifetime), and signature.

---

### 4. Logout / Token Revocation (`POST /oauth/revoke`)

Per RFC 7009, send the refresh token (and optional `token_type_hint`) to `/oauth/revoke`:

```http
POST /oauth/revoke
Content-Type: application/x-www-form-urlencoded

token=<refresh_token>&token_type_hint=refresh_token&client_id=<client_id>
```

Confidential clients must also authenticate via `Authorization: Basic ...` or `client_secret`. The endpoint returns `200 OK` for revoked, unknown, or already-invalid tokens (preventing token scanning).

---

## Error Format Differences

Legacy `/api/v1/auth/login` returned:
```json
{ "error": "InvalidCredentials", "detail": "...", "traceId": "..." }
```

OAuth 2.0 endpoints (`/oauth/token`, `/oauth/revoke`, and non-redirect `/oauth/authorize` errors) follow RFC 6749:
```json
{ "error": "invalid_grant", "error_description": "..." }
```

Common error codes:
- `invalid_request` (`400`) — missing/malformed parameters or non-`application/x-www-form-urlencoded` body.
- `invalid_client` (`401`) — unknown client or invalid client secret.
- `invalid_grant` (`400`) — expired/reused authorization code, PKCE mismatch, or revoked/reused refresh token.
- `unauthorized_client` (`400`) — client is not permitted to use the requested grant type.
- `unsupported_grant_type` (`400`) — grant type is not supported.
- `invalid_scope` (`400`) — requested scope is not allowed for the client.
