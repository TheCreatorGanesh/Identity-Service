using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using IdentityService.Core.Models;
using IdentityService.Infrastructure.Repositories;
using IdentityService.UnitTests.Fakes;

namespace IdentityService.UnitTests.Repositories;

public sealed class PostgresOAuthRefreshTokenRepositoryTests
{
    private readonly FakeOAuthDb _db = new();

    private PostgresOAuthRefreshTokenRepository CreateSut() =>
        new(_db, NullLogger<PostgresOAuthRefreshTokenRepository>.Instance);

    [Fact]
    public async Task CreateAndGetByTokenHashAsync_PersistsAndRetrievesToken()
    {
        var sut = CreateSut();
        var token = new OAuthRefreshTokenRecord(
            Id: Guid.Empty,
            TokenHash: "sha256-hash-1",
            ClientId: "sms-web-ui",
            UserId: "staff-default-001",
            Scopes: ["openid", "offline_access"],
            ExpiresAt: DateTimeOffset.UtcNow.AddDays(14));

        var created = await sut.CreateAsync(token);
        var loaded = await sut.GetByTokenHashAsync("sha256-hash-1");

        created.Id.Should().NotBe(Guid.Empty);
        loaded.Should().NotBeNull();
        loaded!.Id.Should().Be(created.Id);
        loaded.TokenHash.Should().Be("sha256-hash-1");
        loaded.RevokedAt.Should().BeNull();
        loaded.ReplacedByTokenId.Should().BeNull();
    }

    [Fact]
    public async Task RevokeAsync_RevokesOnceAndReturnsFalseWhenAlreadyRevoked()
    {
        var sut = CreateSut();
        var created = await sut.CreateAsync(new OAuthRefreshTokenRecord(
            Id: Guid.NewGuid(),
            TokenHash: "sha256-hash-2",
            ClientId: "sms-web-ui",
            UserId: "staff-default-001",
            Scopes: ["openid"],
            ExpiresAt: DateTimeOffset.UtcNow.AddDays(7)));

        var firstRevoke = await sut.RevokeAsync(created.Id);
        var secondRevoke = await sut.RevokeAsync(created.Id);
        var loaded = await sut.GetByTokenHashAsync("sha256-hash-2");

        firstRevoke.Should().BeTrue();
        secondRevoke.Should().BeFalse();
        loaded!.RevokedAt.Should().NotBeNull();
    }

    [Fact]
    public async Task RotateAsync_RevokesOldTokenLinksReplacementAndBlocksReuse()
    {
        var sut = CreateSut();
        var initial = await sut.CreateAsync(new OAuthRefreshTokenRecord(
            Id: Guid.NewGuid(),
            TokenHash: "sha256-old",
            ClientId: "sms-web-ui",
            UserId: "staff-default-001",
            Scopes: ["openid", "offline_access"],
            ExpiresAt: DateTimeOffset.UtcNow.AddDays(7)));

        var replacement = new OAuthRefreshTokenRecord(
            Id: Guid.Empty,
            TokenHash: "sha256-new",
            ClientId: "sms-web-ui",
            UserId: "staff-default-001",
            Scopes: ["openid", "offline_access"],
            ExpiresAt: DateTimeOffset.UtcNow.AddDays(7));

        var rotated = await sut.RotateAsync(initial.Id, replacement);
        var replayAttempt = await sut.RotateAsync(initial.Id, replacement with { TokenHash = "sha256-replay" });
        var oldToken = await sut.GetByTokenHashAsync("sha256-old");

        rotated.Should().NotBeNull();
        rotated!.TokenHash.Should().Be("sha256-new");
        oldToken!.RevokedAt.Should().NotBeNull();
        oldToken.ReplacedByTokenId.Should().Be(rotated.Id);

        replayAttempt.Should().BeNull();
    }

    [Fact]
    public async Task RotateAsync_WhenTokenExpired_ReturnsNull()
    {
        var sut = CreateSut();
        var expired = await sut.CreateAsync(new OAuthRefreshTokenRecord(
            Id: Guid.NewGuid(),
            TokenHash: "sha256-expired",
            ClientId: "sms-web-ui",
            UserId: "staff-default-001",
            Scopes: ["openid"],
            ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(-5)));

        var result = await sut.RotateAsync(expired.Id, new OAuthRefreshTokenRecord(
            Id: Guid.Empty,
            TokenHash: "sha256-next",
            ClientId: "sms-web-ui",
            UserId: "staff-default-001",
            Scopes: ["openid"],
            ExpiresAt: DateTimeOffset.UtcNow.AddDays(7)));

        result.Should().BeNull();
    }

    [Fact]
    public async Task RevokeAllForUserAsync_RevokesOnlyMatchingActiveTokens()
    {
        var sut = CreateSut();
        await sut.CreateAsync(new OAuthRefreshTokenRecord(
            Guid.NewGuid(), "h1", "client-a", "user-1", ["openid"], DateTimeOffset.UtcNow.AddDays(1)));
        await sut.CreateAsync(new OAuthRefreshTokenRecord(
            Guid.NewGuid(), "h2", "client-b", "user-1", ["openid"], DateTimeOffset.UtcNow.AddDays(1)));
        await sut.CreateAsync(new OAuthRefreshTokenRecord(
            Guid.NewGuid(), "h3", "client-a", "user-2", ["openid"], DateTimeOffset.UtcNow.AddDays(1)));

        var clientARevoked = await sut.RevokeAllForUserAsync("user-1", "client-a");
        var remainingUser1 = await sut.RevokeAllForUserAsync("user-1");

        clientARevoked.Should().Be(1);
        remainingUser1.Should().Be(1);
    }

    [Fact]
    public async Task CreateAsync_WhenNull_ThrowsArgumentNullException()
    {
        var sut = CreateSut();

        var act = () => sut.CreateAsync(null!);

        await act.Should().ThrowAsync<ArgumentNullException>();
    }

    [Fact]
    public async Task RotateAsync_WhenReplacementNull_ThrowsArgumentNullException()
    {
        var sut = CreateSut();

        var act = () => sut.RotateAsync(Guid.NewGuid(), null!);

        await act.Should().ThrowAsync<ArgumentNullException>();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task GetByTokenHashAsync_WhenBlank_ReturnsNull(string tokenHash)
    {
        var sut = CreateSut();

        var result = await sut.GetByTokenHashAsync(tokenHash);

        result.Should().BeNull();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task RevokeAllForUserAsync_WhenBlankUserId_ReturnsZero(string userId)
    {
        var sut = CreateSut();

        var result = await sut.RevokeAllForUserAsync(userId);

        result.Should().Be(0);
    }

    [Fact]
    public async Task RotateAsync_WhenDatabaseThrows_PropagatesExceptionAfterRollback()
    {
        var sut = CreateSut();
        _db.ThrowOnExecute = true;

        var act = () => sut.RotateAsync(Guid.NewGuid(), new OAuthRefreshTokenRecord(
            Guid.NewGuid(), "hash", "client", "user", ["openid"], DateTimeOffset.UtcNow.AddDays(1)));

        await act.Should().ThrowAsync<InvalidOperationException>();
    }
}
