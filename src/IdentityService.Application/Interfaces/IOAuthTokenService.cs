using IdentityService.Core.DTOs;

namespace IdentityService.Application.Interfaces;

/// <summary>
/// Outcome of processing an OAuth 2.0 Token (/oauth/token) or Revocation (/oauth/revoke) request.
/// </summary>
public enum OAuthTokenOutcome
{
    Success,
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    UnauthorizedClient,
    UnsupportedGrantType,
    InvalidScope
}

/// <summary>
/// Discriminated result returned by <see cref="IOAuthTokenService"/> for token issuance.
/// </summary>
public sealed record OAuthTokenResult(
    OAuthTokenOutcome Outcome,
    OAuthTokenResponse? TokenResponse = null,
    string? Error = null,
    string? ErrorDescription = null,
    bool UsedBasicAuth = false
);

/// <summary>
/// Discriminated result returned by <see cref="IOAuthTokenService"/> for token revocation.
/// </summary>
public sealed record OAuthRevokeResult(
    OAuthTokenOutcome Outcome,
    string? Error = null,
    string? ErrorDescription = null,
    bool UsedBasicAuth = false
);

/// <summary>
/// Application service implementing OAuth 2.0 Token Issuance (RFC 6749 Section 4, RFC 7636 PKCE)
/// and Token Revocation (RFC 7009).
/// </summary>
public interface IOAuthTokenService
{
    /// <summary>
    /// Processes a <c>POST /oauth/token</c> request for <c>authorization_code</c>,
    /// <c>refresh_token</c>, or <c>client_credentials</c> grants.
    /// </summary>
    Task<OAuthTokenResult> ExchangeTokenAsync(
        OAuthTokenRequest request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Processes a <c>POST /oauth/revoke</c> request per RFC 7009.
    /// </summary>
    Task<OAuthRevokeResult> RevokeTokenAsync(
        OAuthRevokeRequest request,
        CancellationToken cancellationToken = default);
}
