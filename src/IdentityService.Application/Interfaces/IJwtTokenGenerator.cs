using IdentityService.Core.Models;

namespace IdentityService.Application.Interfaces;

/// <summary>
/// Mints ASP.NET Core JWT tokens for authenticated users and OAuth 2.0 / OIDC clients.
/// </summary>
public interface IJwtTokenGenerator
{
    (string TokenString, int ExpiresInSeconds) GenerateToken(IdentityUserRecord user, bool rememberMe);

    (string TokenString, int ExpiresInSeconds) GenerateOAuthAccessToken(
        IdentityUserRecord user,
        string clientId,
        IReadOnlyList<string> scopes);

    string GenerateIdToken(
        IdentityUserRecord user,
        string clientId,
        IReadOnlyList<string> scopes);

    (string TokenString, int ExpiresInSeconds) GenerateClientCredentialsToken(
        OAuthClientRecord client,
        IReadOnlyList<string> scopes);
}
