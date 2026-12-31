using System.Data.Common;
using Microsoft.Extensions.Logging;
using IdentityService.Core.Interfaces;
using IdentityService.Core.Models;
using IdentityService.Infrastructure.Persistence;

namespace IdentityService.Infrastructure.Repositories;

/// <summary>
/// PostgreSQL implementation of <see cref="IOAuthAuthorizationCodeRepository"/>.
/// </summary>
public sealed class PostgresOAuthAuthorizationCodeRepository : IOAuthAuthorizationCodeRepository
{
    private readonly IDbConnectionFactory _connectionFactory;
    private readonly ILogger<PostgresOAuthAuthorizationCodeRepository> _logger;

    public PostgresOAuthAuthorizationCodeRepository(
        IDbConnectionFactory connectionFactory,
        ILogger<PostgresOAuthAuthorizationCodeRepository> logger)
    {
        _connectionFactory = connectionFactory;
        _logger = logger;
    }

    public async Task CreateAsync(OAuthAuthorizationCodeRecord authorizationCode, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authorizationCode);

        const string sql = """
            INSERT INTO oauth_authorization_codes (
                code, client_id, user_id, redirect_uri, scopes,
                code_challenge, code_challenge_method, expires_at
            )
            VALUES (
                @Code, @ClientId, @UserId, @RedirectUri, @Scopes,
                @CodeChallenge, @CodeChallengeMethod, @ExpiresAt
            );
            """;

        await using var connection = await _connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.AddParameter("@Code", authorizationCode.Code);
        command.AddParameter("@ClientId", authorizationCode.ClientId);
        command.AddParameter("@UserId", authorizationCode.UserId);
        command.AddParameter("@RedirectUri", authorizationCode.RedirectUri);
        command.AddParameter("@Scopes", authorizationCode.Scopes.ToArray());
        command.AddParameter("@CodeChallenge", authorizationCode.CodeChallenge);
        command.AddParameter("@CodeChallengeMethod", authorizationCode.CodeChallengeMethod);
        command.AddParameter("@ExpiresAt", authorizationCode.ExpiresAt);

        await command.ExecuteNonQueryAsync(cancellationToken);
        _logger.LogDebug("Persisted OAuth authorization code for client {ClientId} and user {UserId}",
            authorizationCode.ClientId, authorizationCode.UserId);
    }

    public async Task<OAuthAuthorizationCodeRecord?> ConsumeAsync(string code, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return null;
        }

        const string sql = """
            UPDATE oauth_authorization_codes
            SET consumed_at = NOW()
            WHERE code = @Code
              AND consumed_at IS NULL
              AND expires_at > NOW()
            RETURNING code, client_id, user_id, redirect_uri, scopes,
                      code_challenge, code_challenge_method, expires_at, consumed_at, created_at;
            """;

        await using var connection = await _connectionFactory.CreateOpenConnectionAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.AddParameter("@Code", code);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            _logger.LogWarning("Authorization code could not be consumed (missing, expired, or already used).");
            return null;
        }

        return MapAuthorizationCode(reader);
    }

    private static OAuthAuthorizationCodeRecord MapAuthorizationCode(DbDataReader reader) =>
        new(
            Code: reader.GetString(reader.GetOrdinal("code")),
            ClientId: reader.GetString(reader.GetOrdinal("client_id")),
            UserId: reader.GetString(reader.GetOrdinal("user_id")),
            RedirectUri: reader.GetString(reader.GetOrdinal("redirect_uri")),
            Scopes: reader.GetStringArray("scopes"),
            CodeChallenge: reader.GetString(reader.GetOrdinal("code_challenge")),
            CodeChallengeMethod: reader.GetString(reader.GetOrdinal("code_challenge_method")),
            ExpiresAt: reader.GetDateTimeOffset("expires_at"),
            ConsumedAt: reader.GetNullableDateTimeOffset("consumed_at"),
            CreatedAt: reader.GetNullableDateTimeOffset("created_at")
        );
}
