using System.Data.Common;

namespace IdentityService.Infrastructure.Persistence;

/// <summary>
/// Creates open database connections for Infrastructure repositories.
/// </summary>
public interface IDbConnectionFactory
{
    /// <summary>
    /// Creates and opens a <see cref="DbConnection"/> asynchronously.
    /// </summary>
    Task<DbConnection> CreateOpenConnectionAsync(CancellationToken cancellationToken = default);
}
