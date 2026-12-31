namespace IdentityService.Core.Models;

/// <summary>
/// Represents a persisted OAuth 2.0 refresh token supporting revocation and rotation.
/// </summary>
public sealed record OAuthRefreshTokenRecord(
    Guid Id,
    string TokenHash,
    string ClientId,
    string UserId,
    IReadOnlyList<string> Scopes,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? RevokedAt = null,
    Guid? ReplacedByTokenId = null,
    DateTimeOffset? CreatedAt = null
);
