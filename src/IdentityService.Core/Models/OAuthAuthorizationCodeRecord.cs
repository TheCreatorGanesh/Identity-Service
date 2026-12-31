namespace IdentityService.Core.Models;

/// <summary>
/// Represents a single-use OAuth 2.0 authorization code with PKCE metadata.
/// </summary>
public sealed record OAuthAuthorizationCodeRecord(
    string Code,
    string ClientId,
    string UserId,
    string RedirectUri,
    IReadOnlyList<string> Scopes,
    string CodeChallenge,
    string CodeChallengeMethod,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? ConsumedAt = null,
    DateTimeOffset? CreatedAt = null
);
