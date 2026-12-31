using System.Data.Common;
using Microsoft.Extensions.Logging;
using IdentityService.Core.Interfaces;
using IdentityService.Core.Models;
using IdentityService.Infrastructure.Persistence;

namespace IdentityService.Infrastructure.Repositories;

/// <summary>
/// PostgreSQL implementation of <see cref="IOAuthRefreshTokenRepository"/>.
/// </summary>
public sealed class PostgresOAuthRefreshTokenRepository : IOAuthRefreshTokenRepository
{
    private readonly IDbConnectionFactory _connectionFactory;
    private readonly ILogger<PostgresOAuthRefreshTokenRepository> _logger;

    public PostgresOAuthRefreshTokenRepository(
        IDbConnectionFactory connectionFactory,
        ILogger<PostgresOAuthRefreshTokenRepository> logger)
    {
        _connectionFactory = connectionFactory;
        _logger = logger;
    }

    public async Task<OAuthRefreshTokenRecord> CreateAsync(OAuthRefreshTokenRecord refreshToken, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(refreshToken);

        var tokenId = refreshToken.Id == Guid.Empty ? Guid.NewGuid() : refreshToken.Id;

        await using var connection = await _connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        return await InsertTokenAsync(connection, transaction: null, refreshToken with { Id = tokenId }, cancellationToken);
    }

    public async Task<OAuthRefreshTokenRecord?> GetByTokenHashAsync(string tokenHash, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(tokenHash))
        {
            return null;
        }

        const string sql = """
            SELECT id, token_hash, client_id, user_id, scopes,
                   expires_at, revoked_at, replaced_by_token_id, created_at
            FROM oauth_refresh_tokens
            WHERE token_hash = @TokenHash
            LIMIT 1;
            """;

        await using var connection = await _connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.AddParameter("@TokenHash", tokenHash);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return MapRefreshToken(reader);
    }

    public async Task<bool> RevokeAsync(Guid tokenId, DateTimeOffset? revokedAt = null, CancellationToken cancellationToken = default)
    {
        const string sql = """
            UPDATE oauth_refresh_tokens
            SET revoked_at = @RevokedAt
            WHERE id = @Id
              AND revoked_at IS NULL;
            """;

        await using var connection = await _connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.AddParameter("@Id", tokenId);
        command.AddParameter("@RevokedAt", revokedAt ?? DateTimeOffset.UtcNow);

        var updated = await command.ExecuteNonQueryAsync(cancellationToken);
        return updated > 0;
    }

    public async Task<OAuthRefreshTokenRecord?> RotateAsync(
        Guid currentTokenId,
        OAuthRefreshTokenRecord replacementToken,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(replacementToken);

        var replacementId = replacementToken.Id == Guid.Empty ? Guid.NewGuid() : replacementToken.Id;
        var tokenToInsert = replacementToken with { Id = replacementId };

        await using var connection = await _connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);

        try
        {
            const string lockSql = """
                SELECT id
                FROM oauth_refresh_tokens
                WHERE id = @CurrentId
                  AND revoked_at IS NULL
                  AND expires_at > NOW()
                FOR UPDATE;
                """;

            await using (var lockCmd = connection.CreateCommand())
            {
                lockCmd.Transaction = transaction;
                lockCmd.CommandText = lockSql;
                lockCmd.AddParameter("@CurrentId", currentTokenId);

                var activeId = await lockCmd.ExecuteScalarAsync(cancellationToken);
                if (activeId is null || activeId is DBNull)
                {
                    await transaction.RollbackAsync(cancellationToken);
                    _logger.LogWarning("Refresh token {TokenId} cannot be rotated (missing, revoked, or expired).", currentTokenId);
                    return null;
                }
            }

            var created = await InsertTokenAsync(connection, transaction, tokenToInsert, cancellationToken);

            const string revokeSql = """
                UPDATE oauth_refresh_tokens
                SET revoked_at = NOW(),
                    replaced_by_token_id = @ReplacedByTokenId
                WHERE id = @CurrentId
                  AND revoked_at IS NULL;
                """;

            await using (var revokeCmd = connection.CreateCommand())
            {
                revokeCmd.Transaction = transaction;
                revokeCmd.CommandText = revokeSql;
                revokeCmd.AddParameter("@CurrentId", currentTokenId);
                revokeCmd.AddParameter("@ReplacedByTokenId", created.Id);
                await revokeCmd.ExecuteNonQueryAsync(cancellationToken);
            }

            await transaction.CommitAsync(cancellationToken);
            _logger.LogInformation("Rotated refresh token {OldTokenId} -> {NewTokenId}", currentTokenId, created.Id);
            return created;
        }
        catch
        {
            await transaction.RollbackAsync(cancellationToken);
            throw;
        }
    }

    public async Task<int> RevokeAllForUserAsync(string userId, string? clientId = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(userId))
        {
            return 0;
        }

        var sql = string.IsNullOrWhiteSpace(clientId)
            ? """
              UPDATE oauth_refresh_tokens
              SET revoked_at = NOW()
              WHERE user_id = @UserId
                AND revoked_at IS NULL;
              """
            : """
              UPDATE oauth_refresh_tokens
              SET revoked_at = NOW()
              WHERE user_id = @UserId
                AND client_id = @ClientId
                AND revoked_at IS NULL;
              """;

        await using var connection = await _connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.AddParameter("@UserId", userId);
        if (!string.IsNullOrWhiteSpace(clientId))
        {
            command.AddParameter("@ClientId", clientId);
        }

        return await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static async Task<OAuthRefreshTokenRecord> InsertTokenAsync(
        DbConnection connection,
        DbTransaction? transaction,
        OAuthRefreshTokenRecord token,
        CancellationToken cancellationToken)
    {
        const string sql = """
            INSERT INTO oauth_refresh_tokens (
                id, token_hash, client_id, user_id, scopes,
                expires_at, revoked_at, replaced_by_token_id
            )
            VALUES (
                @Id, @TokenHash, @ClientId, @UserId, @Scopes,
                @ExpiresAt, @RevokedAt, @ReplacedByTokenId
            )
            RETURNING id, token_hash, client_id, user_id, scopes,
                      expires_at, revoked_at, replaced_by_token_id, created_at;
            """;

        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.AddParameter("@Id", token.Id);
        command.AddParameter("@TokenHash", token.TokenHash);
        command.AddParameter("@ClientId", token.ClientId);
        command.AddParameter("@UserId", token.UserId);
        command.AddParameter("@Scopes", token.Scopes.ToArray());
        command.AddParameter("@ExpiresAt", token.ExpiresAt);
        command.AddParameter("@RevokedAt", token.RevokedAt);
        command.AddParameter("@ReplacedByTokenId", token.ReplacedByTokenId);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        await reader.ReadAsync(cancellationToken);
        return MapRefreshToken(reader);
    }

    private static OAuthRefreshTokenRecord MapRefreshToken(DbDataReader reader) =>
        new(
            Id: reader.GetGuid(reader.GetOrdinal("id")),
            TokenHash: reader.GetString(reader.GetOrdinal("token_hash")),
            ClientId: reader.GetString(reader.GetOrdinal("client_id")),
            UserId: reader.GetString(reader.GetOrdinal("user_id")),
            Scopes: reader.GetStringArray("scopes"),
            ExpiresAt: reader.GetDateTimeOffset("expires_at"),
            RevokedAt: reader.GetNullableDateTimeOffset("revoked_at"),
            ReplacedByTokenId: reader.GetNullableGuid("replaced_by_token_id"),
            CreatedAt: reader.GetNullableDateTimeOffset("created_at")
        );
}
