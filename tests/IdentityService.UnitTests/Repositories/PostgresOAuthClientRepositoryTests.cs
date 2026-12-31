using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using IdentityService.Core.Models;
using IdentityService.Infrastructure.Repositories;
using IdentityService.UnitTests.Fakes;

namespace IdentityService.UnitTests.Repositories;

public sealed class PostgresOAuthClientRepositoryTests
{
    private readonly FakeOAuthDb _db = new();

    private PostgresOAuthClientRepository CreateSut() =>
        new(_db, NullLogger<PostgresOAuthClientRepository>.Instance);

    [Fact]
    public async Task CreateAndGetByClientIdAsync_PersistsAndRetrievesClient()
    {
        var sut = CreateSut();
        var client = new OAuthClientRecord(
            ClientId: "sms-web-ui",
            ClientName: "School Management Web UI",
            ClientSecretHash: null,
            RedirectUris: ["https://app.school.local/callback"],
            AllowedGrantTypes: ["authorization_code", "refresh_token"],
            AllowedScopes: ["openid", "profile", "email"],
            IsConfidential: false,
            IsActive: true);

        await sut.CreateAsync(client);
        var loaded = await sut.GetByClientIdAsync("  sms-web-ui  ");

        loaded.Should().NotBeNull();
        loaded!.ClientId.Should().Be("sms-web-ui");
        loaded.ClientName.Should().Be("School Management Web UI");
        loaded.ClientSecretHash.Should().BeNull();
        loaded.RedirectUris.Should().Equal("https://app.school.local/callback");
        loaded.AllowedGrantTypes.Should().Equal("authorization_code", "refresh_token");
        loaded.AllowedScopes.Should().Equal("openid", "profile", "email");
        loaded.IsConfidential.Should().BeFalse();
        loaded.IsActive.Should().BeTrue();
        loaded.CreatedAt.Should().NotBeNull();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task GetByClientIdAsync_WhenBlank_ReturnsNull(string clientId)
    {
        var sut = CreateSut();

        var result = await sut.GetByClientIdAsync(clientId);

        result.Should().BeNull();
    }

    [Fact]
    public async Task GetByClientIdAsync_WhenNotFound_ReturnsNull()
    {
        var sut = CreateSut();

        var result = await sut.GetByClientIdAsync("unknown-client");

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
