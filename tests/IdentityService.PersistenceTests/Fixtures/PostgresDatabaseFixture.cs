using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Npgsql;
using IdentityService.Core.Configuration;
using IdentityService.Infrastructure.Migrations;
using IdentityService.Infrastructure.Persistence;

namespace IdentityService.PersistenceTests.Fixtures;

/// <summary>
/// Provides a live PostgreSQL connection and ensures embedded migrations are applied
/// when a PostgreSQL instance is configured and reachable.
/// </summary>
public sealed class PostgresDatabaseFixture
{
    public string ConnectionString { get; }
    public bool IsDatabaseAvailable { get; }
    public IDbConnectionFactory ConnectionFactory { get; }

    public PostgresDatabaseFixture()
    {
        ConnectionString = Environment.GetEnvironmentVariable("POSTGRES_CONNECTION_STRING")
            ?? Environment.GetEnvironmentVariable("ConnectionStrings__PostgreSQL")
            ?? string.Empty;

        var options = Options.Create(new AuthAppSettings
        {
            ConnectionStrings = new ConnectionStringsOptions
            {
                PostgreSQL = ConnectionString
            }
        });

        ConnectionFactory = new NpgsqlConnectionFactory(options);
        IsDatabaseAvailable = TryInitializeDatabase(options);
    }

    private bool TryInitializeDatabase(IOptions<AuthAppSettings> options)
    {
        if (string.IsNullOrWhiteSpace(ConnectionString))
        {
            return false;
        }

        try
        {
            var runner = new PostgresMigrationRunner(options, NullLogger<PostgresMigrationRunner>.Instance);
            runner.ApplyMigrationsAsync().GetAwaiter().GetResult();
            return true;
        }
        catch
        {
            return false;
        }
    }

    public async Task<NpgsqlConnection> OpenConnectionAsync()
    {
        var connection = new NpgsqlConnection(ConnectionString);
        await connection.OpenAsync();
        return connection;
    }
}
