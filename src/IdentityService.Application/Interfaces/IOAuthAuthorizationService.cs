using IdentityService.Core.DTOs;

namespace IdentityService.Application.Interfaces;

/// <summary>
/// Outcome of processing an OAuth 2.0 Authorization Endpoint (/oauth/authorize) request.
/// </summary>
public enum OAuthAuthorizeOutcome
{
    /// <summary>
    /// Client or redirect_uri is missing, unknown, inactive, or mismatched.
    /// Per RFC 6749 Section 4.1.2.1, the server MUST NOT redirect and must return 400 Bad Request directly.
    /// </summary>
    InvalidClientOrRedirectUri,

    /// <summary>
    /// Client and redirect_uri are valid, but the request is invalid or denied.
    /// Per RFC 6749 Section 4.1.2.1, the server MUST redirect to redirect_uri with error and state.
    /// </summary>
    RedirectError,

    /// <summary>
    /// The authorization request is valid, and the user must authenticate to proceed.
    /// </summary>
    LoginRequired,

    /// <summary>
    /// The user is authenticated and a single-use authorization code has been issued.
    /// The server MUST redirect to redirect_uri with code and state.
    /// </summary>
    RedirectSuccess,

    /// <summary>
    /// Credential authentication failed (e.g. invalid email/password); return 401 so the user can retry.
    /// </summary>
    AuthenticationFailed,

    /// <summary>
    /// External identity provider is unavailable (503 Service Unavailable).
    /// </summary>
    ProviderUnavailable
}

/// <summary>
/// Discriminated result returned by <see cref="IOAuthAuthorizationService"/>.
/// </summary>
public sealed record OAuthAuthorizeResult(
    OAuthAuthorizeOutcome Outcome,
    string? RedirectUrl = null,
    string? Error = null,
    string? ErrorDescription = null,
    OAuthAuthorizePromptResponse? Prompt = null,
    string? AuthorizationCode = null
);

/// <summary>
/// Application service implementing the OAuth 2.0 Authorization Endpoint (RFC 6749 Section 4.1)
/// with mandatory PKCE (RFC 7636 S256).
/// </summary>
public interface IOAuthAuthorizationService
{
    /// <summary>
    /// Processes a GET /oauth/authorize request. If <paramref name="authenticatedUserEmail"/> is provided,
    /// immediately issues an authorization code; otherwise returns <see cref="OAuthAuthorizeOutcome.LoginRequired"/>.
    /// </summary>
    Task<OAuthAuthorizeResult> AuthorizeAsync(
        OAuthAuthorizeRequest request,
        string? authenticatedUserEmail,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Processes a POST /oauth/authorize request with user credentials,
    /// authenticates via <c>IExternalIdentityProvider</c>, and issues a short-lived authorization code.
    /// </summary>
    Task<OAuthAuthorizeResult> AuthorizeWithCredentialsAsync(
        OAuthAuthorizeSubmitRequest request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Processes an explicit resource owner denial for an OAuth 2.0 authorization request,
    /// validating the client and redirect_uri before returning an <c>access_denied</c> redirect.
    /// </summary>
    Task<OAuthAuthorizeResult> DenyAuthorizationAsync(
        OAuthAuthorizeRequest request,
        CancellationToken cancellationToken = default);
}
