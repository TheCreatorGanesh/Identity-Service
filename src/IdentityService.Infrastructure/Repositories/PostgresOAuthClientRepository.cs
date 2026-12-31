using System.Data.Common;
using Microsoft.Extensions.Logging;
using IdentityService.Core.Interfaces;
using IdentityService.Core.Models;
using IdentityService.Infrastructure.Persistence;

namespace IdentityService.Infrastructure.Repositories;

/// <summary>
/// PostgreSQL implementation of <see cref="IOAuthClientRepository"/>.
/// </summary>
public sealed class PostgresOAuthClientRepository : IOAuthClientRepository
{
    private readonly IDbConnectionFactory _connectionFactory;
    private readonly ILogger<PostgresOAuthClientRepository> _logger;

    public PostgresOAuthClientRepository(
        IDbConnectionFactory connectionFactory,
        ILogger<PostgresOAuthClientRepository> logger)
    {
        _connectionFactory = connectionFactory;
        _logger = logger;
    }

    public async Task<OAuthClientRecord?> GetByClientIdAsync(string clientId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(clientId))
        {
            return null;
        }

        const string sql = """
            SELECT client_id, client_name, client_secret_hash, redirect_uris,
                   allowed_grant_types, allowed_scopes, is_confidential, is_active,
                   created_at, updated_at
            FROM oauth_clients
            WHERE client_id = @ClientId
            LIMIT 1;
            """;

        await using var connection = await _connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.AddParameter("@ClientId", clientId.Trim());

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            _logger.LogDebug("OAuth client not found for ClientId: {ClientId}", clientId);
            return null;
        }

        return MapClient(reader);
    }

    public async Task CreateAsync(OAuthClientRecord client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);

        const string sql = """
            INSERT INTO oauth_clients (
                client_id, client_name, client_secret_hash, redirect_uris,
                allowed_grant_types, allowed_scopes, is_confidential, is_active
            )
            VALUES (
                @ClientId, @ClientName, @ClientSecretHash, @RedirectUris,
                @AllowedGrantTypes, @AllowedScopes, @IsConfidential, @IsActive
            );
            """;

        await using var connection = await _connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.AddParameter("@ClientId", client.ClientId);
        command.AddParameter("@ClientName", client.ClientName);
        command.AddParameter("@ClientSecretHash", client.ClientSecretHash);
        command.AddParameter("@RedirectUris", client.RedirectUris.ToArray());
        command.AddParameter("@AllowedGrantTypes", client.AllowedGrantTypes.ToArray());
        command.AddParameter("@AllowedScopes", client.AllowedScopes.ToArray());
        command.AddParameter("@IsConfidential", client.IsConfidential);
        command.AddParameter("@IsActive", client.IsActive);

        await command.ExecuteNonQueryAsync(cancellationToken);
        _logger.LogInformation("Registered OAuth client: {ClientId}", client.ClientId);
    }

    private static OAuthClientRecord MapClient(DbDataReader reader) =>
        new(
            ClientId: reader.GetString(reader.GetOrdinal("client_id")),
            ClientName: reader.GetString(reader.GetOrdinal("client_name")),
            ClientSecretHash: reader.GetNullableString("client_secret_hash"),
            RedirectUris: reader.GetStringArray("redirect_uris"),
            AllowedGrantTypes: reader.GetStringArray("allowed_grant_types"),
            AllowedScopes: reader.GetStringArray("allowed_scopes"),
            IsConfidential: reader.GetBoolean(reader.GetOrdinal("is_confidential")),
            IsActive: reader.GetBoolean(reader.GetOrdinal("is_active")),
            CreatedAt: reader.GetNullableDateTimeOffset("created_at"),
            UpdatedAt: reader.GetNullableDateTimeOffset("updated_at")
        );
}
