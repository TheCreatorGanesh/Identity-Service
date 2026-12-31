using IdentityService.Core.Models;

namespace IdentityService.Core.Interfaces;

/// <summary>
/// Persistence abstraction for single-use OAuth 2.0 authorization codes.
/// </summary>
public interface IOAuthAuthorizationCodeRepository
{
    /// <summary>
    /// Stores a newly issued authorization code.
    /// </summary>
    Task CreateAsync(OAuthAuthorizationCodeRecord authorizationCode, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically consumes an active, unconsumed authorization code and returns its record,
    /// or <see langword="null"/> if the code does not exist, is already consumed, or is expired.
    /// </summary>
    Task<OAuthAuthorizationCodeRecord?> ConsumeAsync(string code, CancellationToken cancellationToken = default);
}
