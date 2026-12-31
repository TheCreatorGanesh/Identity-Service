using System.Data.Common;
using Microsoft.Extensions.Options;
using Npgsql;
using IdentityService.Core.Configuration;

namespace IdentityService.Infrastructure.Persistence;

/// <summary>
/// PostgreSQL implementation of <see cref="IDbConnectionFactory"/> backed by Npgsql.
/// </summary>
public sealed class NpgsqlConnectionFactory : IDbConnectionFactory
{
    private readonly string _connectionString;

    public NpgsqlConnectionFactory(IOptions<AuthAppSettings> appSettings)
    {
        _connectionString = appSettings.Value.ConnectionStrings.PostgreSQL;
    }

    public async Task<DbConnection> CreateOpenConnectionAsync(CancellationToken cancellationToken = default)
    {
        var connection = new NpgsqlConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        return connection;
    }
}
