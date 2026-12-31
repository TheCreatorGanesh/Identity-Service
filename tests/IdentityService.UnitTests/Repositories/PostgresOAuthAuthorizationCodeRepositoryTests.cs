using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using IdentityService.Core.Models;
using IdentityService.Infrastructure.Repositories;
using IdentityService.UnitTests.Fakes;

namespace IdentityService.UnitTests.Repositories;

public sealed class PostgresOAuthAuthorizationCodeRepositoryTests
{
    private readonly FakeOAuthDb _db = new();

    private PostgresOAuthAuthorizationCodeRepository CreateSut() =>
        new(_db, NullLogger<PostgresOAuthAuthorizationCodeRepository>.Instance);

    [Fact]
    public async Task ConsumeAsync_WhenValidAndUnconsumed_ConsumesSingleUseCode()
    {
        var sut = CreateSut();
        var record = new OAuthAuthorizationCodeRecord(
            Code: "auth-code-123",
            ClientId: "sms-web-ui",
            UserId: "staff-default-001",
            RedirectUri: "https://app.school.local/callback",
            Scopes: ["openid", "profile"],
            CodeChallenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            CodeChallengeMethod: "S256",
            ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(5));

        await sut.CreateAsync(record);

        var firstConsume = await sut.ConsumeAsync("auth-code-123");
        var secondConsume = await sut.ConsumeAsync("auth-code-123");

        firstConsume.Should().NotBeNull();
        firstConsume!.Code.Should().Be("auth-code-123");
        firstConsume.ClientId.Should().Be("sms-web-ui");
        firstConsume.UserId.Should().Be("staff-default-001");
        firstConsume.CodeChallengeMethod.Should().Be("S256");
        firstConsume.ConsumedAt.Should().NotBeNull();

        secondConsume.Should().BeNull();
    }

    [Fact]
    public async Task ConsumeAsync_WhenExpired_ReturnsNull()
    {
        var sut = CreateSut();
        var expired = new OAuthAuthorizationCodeRecord(
            Code: "expired-code",
            ClientId: "sms-web-ui",
            UserId: "staff-default-001",
            RedirectUri: "https://app.school.local/callback",
            Scopes: ["openid"],
            CodeChallenge: "challenge",
            CodeChallengeMethod: "S256",
            ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(-1));

        await sut.CreateAsync(expired);

        var result = await sut.ConsumeAsync("expired-code");

        result.Should().BeNull();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task ConsumeAsync_WhenBlank_ReturnsNull(string code)
    {
        var sut = CreateSut();

        var result = await sut.ConsumeAsync(code);

        result.Should().BeNull();
    }

    [Fact]
    public async Task CreateAsync_WhenNull_ThrowsArgumentNullException()
    {
        var sut = CreateSut();

        var act = () => sut.CreateAsync(null!);

        await act.Should().ThrowAsync<ArgumentNullException>();
    }
}
