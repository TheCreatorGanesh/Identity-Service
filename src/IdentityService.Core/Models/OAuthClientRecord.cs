namespace IdentityService.Core.Models;

/// <summary>
/// Represents a registered OAuth 2.0 client persisted in the client registry.
/// </summary>
public sealed record OAuthClientRecord(
    string ClientId,
    string ClientName,
    string? ClientSecretHash,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> AllowedGrantTypes,
    IReadOnlyList<string> AllowedScopes,
    bool IsConfidential,
    bool IsActive = true,
    DateTimeOffset? CreatedAt = null,
    DateTimeOffset? UpdatedAt = null
);
