using IdentityService.Core.Models;

namespace IdentityService.Core.Interfaces;

/// <summary>
/// Persistence abstraction for OAuth 2.0 refresh tokens, supporting revocation and rotation.
/// </summary>
public interface IOAuthRefreshTokenRepository
{
    /// <summary>
    /// Persists a new refresh token record and returns the saved instance.
    /// </summary>
    Task<OAuthRefreshTokenRecord> CreateAsync(OAuthRefreshTokenRecord refreshToken, CancellationToken cancellationToken = default);

    /// <summary>
    /// Retrieves a refresh token record by its hashed token value.
    /// </summary>
    Task<OAuthRefreshTokenRecord?> GetByTokenHashAsync(string tokenHash, CancellationToken cancellationToken = default);

    /// <summary>
    /// Revokes a refresh token by its unique identifier.
    /// </summary>
    Task<bool> RevokeAsync(Guid tokenId, DateTimeOffset? revokedAt = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically revokes <paramref name="currentTokenId"/> and links it to <paramref name="replacementToken"/>.
    /// Returns the created replacement token, or <see langword="null"/> if the current token is missing, revoked, or expired.
    /// </summary>
    Task<OAuthRefreshTokenRecord?> RotateAsync(
        Guid currentTokenId,
        OAuthRefreshTokenRecord replacementToken,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Revokes all active refresh tokens for a user, optionally scoped to a specific client.
    /// </summary>
    Task<int> RevokeAllForUserAsync(string userId, string? clientId = null, CancellationToken cancellationToken = default);
}
