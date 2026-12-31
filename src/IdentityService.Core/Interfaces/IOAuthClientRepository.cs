using IdentityService.Core.Models;

namespace IdentityService.Core.Interfaces;

/// <summary>
/// Persistence abstraction for managing registered OAuth 2.0 clients.
/// </summary>
public interface IOAuthClientRepository
{
    /// <summary>
    /// Retrieves an OAuth 2.0 client by its public <paramref name="clientId"/>.
    /// </summary>
    Task<OAuthClientRecord?> GetByClientIdAsync(string clientId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Persists a new OAuth 2.0 client in the registry.
    /// </summary>
    Task CreateAsync(OAuthClientRecord client, CancellationToken cancellationToken = default);
}
