using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using IdentityService.Core.Models;
using IdentityService.Infrastructure.Repositories;
using IdentityService.IntegrationTests.Fixtures;

namespace IdentityService.IntegrationTests.Tests;

public sealed class OAuthPersistenceIntegrationTests : IClassFixture<PostgresDatabaseFixture>
{
    private readonly PostgresDatabaseFixture _fixture;

    public OAuthPersistenceIntegrationTests(PostgresDatabaseFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    public async Task OAuthRepositories_RoundTripClientCodeAndRefreshTokenRotation_InPostgres()
    {
        if (!_fixture.IsDatabaseAvailable)
        {
            return;
        }

        var clientRepo = new PostgresOAuthClientRepository(
            _fixture.ConnectionFactory,
            NullLogger<PostgresOAuthClientRepository>.Instance);
        var codeRepo = new PostgresOAuthAuthorizationCodeRepository(
            _fixture.ConnectionFactory,
            NullLogger<PostgresOAuthAuthorizationCodeRepository>.Instance);
        var refreshRepo = new PostgresOAuthRefreshTokenRepository(
            _fixture.ConnectionFactory,
            NullLogger<PostgresOAuthRefreshTokenRepository>.Instance);

        var suffix = Guid.NewGuid().ToString("N")[..8];
        var clientId = $"it-client-{suffix}";
        var codeValue = $"it-code-{suffix}";
        const string seededUserId = "staff-default-001";

        try
        {
            var client = new OAuthClientRecord(
                ClientId: clientId,
                ClientName: "Integration Test Client",
                ClientSecretHash: null,
                RedirectUris: ["https://localhost:3000/callback"],
                AllowedGrantTypes: ["authorization_code", "refresh_token"],
                AllowedScopes: ["openid", "profile", "offline_access"],
                IsConfidential: false,
                IsActive: true);

            await clientRepo.CreateAsync(client);
            var fetchedClient = await clientRepo.GetByClientIdAsync(clientId);
            fetchedClient.Should().NotBeNull();
            fetchedClient!.RedirectUris.Should().Equal("https://localhost:3000/callback");

            await codeRepo.CreateAsync(new OAuthAuthorizationCodeRecord(
                Code: codeValue,
                ClientId: clientId,
                UserId: seededUserId,
                RedirectUri: "https://localhost:3000/callback",
                Scopes: ["openid", "profile"],
                CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                CodeChallengeMethod: "S256",
                ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(5)));

            var consumed = await codeRepo.ConsumeAsync(codeValue);
            var replayed = await codeRepo.ConsumeAsync(codeValue);

            consumed.Should().NotBeNull();
            consumed!.ConsumedAt.Should().NotBeNull();
            replayed.Should().BeNull();

            var initialToken = await refreshRepo.CreateAsync(new OAuthRefreshTokenRecord(
                Id: Guid.NewGuid(),
                TokenHash: $"it-hash-1-{suffix}",
                ClientId: clientId,
                UserId: seededUserId,
                Scopes: ["openid", "offline_access"],
                ExpiresAt: DateTimeOffset.UtcNow.AddDays(7)));

            var rotatedToken = await refreshRepo.RotateAsync(
                initialToken.Id,
                new OAuthRefreshTokenRecord(
                    Id: Guid.NewGuid(),
                    TokenHash: $"it-hash-2-{suffix}",
                    ClientId: clientId,
                    UserId: seededUserId,
                    Scopes: ["openid", "offline_access"],
                    ExpiresAt: DateTimeOffset.UtcNow.AddDays(7)));

            rotatedToken.Should().NotBeNull();
            var oldAfterRotate = await refreshRepo.GetByTokenHashAsync($"it-hash-1-{suffix}");
            oldAfterRotate!.RevokedAt.Should().NotBeNull();
            oldAfterRotate.ReplacedByTokenId.Should().Be(rotatedToken!.Id);

            var revokedCount = await refreshRepo.RevokeAllForUserAsync(seededUserId, clientId);
            revokedCount.Should().Be(1);
        }
        finally
        {
            await using var conn = await _fixture.OpenConnectionAsync();
            await using var cmd = new NpgsqlCommand("DELETE FROM oauth_clients WHERE client_id = @ClientId;", conn);
            cmd.Parameters.AddWithValue("@ClientId", clientId);
            await cmd.ExecuteNonQueryAsync();
        }
    }
}
