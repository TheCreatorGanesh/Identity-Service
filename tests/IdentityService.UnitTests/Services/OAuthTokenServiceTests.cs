using System.Buffers.Text;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using IdentityService.Application.Interfaces;
using IdentityService.Application.Services;
using IdentityService.Core.Configuration;
using IdentityService.Core.DTOs;
using IdentityService.Core.Interfaces;
using IdentityService.Core.Models;
using Xunit;

namespace IdentityService.UnitTests.Services;

public sealed class OAuthTokenServiceTests : IDisposable
{
    private const string PublicClientId = "sms-web-ui";
    private const string ConfidentialClientId = "sms-backend-api";
    private const string ClientSecret = "super-secret-value-123";
    private const string RedirectUri = "https://app.sms.local/callback";
    private const string CodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string UserId = "staff-123";

    private readonly IOAuthClientRepository _clientRepo = Substitute.For<IOAuthClientRepository>();
    private readonly IOAuthAuthorizationCodeRepository _codeRepo = Substitute.For<IOAuthAuthorizationCodeRepository>();
    private readonly IOAuthRefreshTokenRepository _refreshTokenRepo = Substitute.For<IOAuthRefreshTokenRepository>();
    private readonly IIdentityUserRepository _userRepo = Substitute.For<IIdentityUserRepository>();
    private readonly AsymmetricSigningKeyProvider _signingKeyProvider;
    private readonly JwtTokenGenerator _jwtTokenGenerator;

    public OAuthTokenServiceTests()
    {
        var jwtOptions = Options.Create(new JwtOptions
        {
            Issuer = "https://identity.sms.local",
            Audience = "https://api.sms.local"
        });
        _signingKeyProvider = new AsymmetricSigningKeyProvider(jwtOptions);
        _jwtTokenGenerator = new JwtTokenGenerator(jwtOptions, _signingKeyProvider);
    }

    public void Dispose() => _signingKeyProvider.Dispose();

    private OAuthTokenService CreateSut() =>
        new(
            _clientRepo,
            _codeRepo,
            _refreshTokenRepo,
            _userRepo,
            _jwtTokenGenerator,
            NullLogger<OAuthTokenService>.Instance);

    private static string ComputeS256Challenge(string verifier) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    private static OAuthClientRecord CreatePublicClient() =>
        new(
            ClientId: PublicClientId,
            ClientName: "SMS Web UI",
            ClientSecretHash: null,
            RedirectUris: [RedirectUri],
            AllowedGrantTypes: ["authorization_code", "refresh_token"],
            AllowedScopes: ["openid", "profile", "email"],
            IsConfidential: false,
            IsActive: true);

    private static OAuthClientRecord CreateConfidentialClient() =>
        new(
            ClientId: ConfidentialClientId,
            ClientName: "SMS Backend API",
            ClientSecretHash: OAuthCryptoHelper.HashSecretOrToken(ClientSecret),
            RedirectUris: [RedirectUri],
            AllowedGrantTypes: ["authorization_code", "refresh_token", "client_credentials"],
            AllowedScopes: ["openid", "profile", "email", "api.read", "api.write"],
            IsConfidential: true,
            IsActive: true);

    private static IdentityUserRecord CreateUser() =>
        new(
            AggregateId: UserId,
            Username: "elena_r",
            Name: "Dr. Elena Rodriguez",
            Email: "dr.elena@academic.edu",
            Phone: "+1555123456");

    private static OAuthAuthorizationCodeRecord CreateAuthCode(
        string clientId = PublicClientId,
        IReadOnlyList<string>? scopes = null) =>
        new(
            Code: "auth-code-xyz",
            ClientId: clientId,
            UserId: UserId,
            RedirectUri: RedirectUri,
            Scopes: scopes ?? ["openid", "profile", "email"],
            CodeChallenge: ComputeS256Challenge(CodeVerifier),
            CodeChallengeMethod: "S256",
            ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(5));

    [Fact]
    public async Task ExchangeTokenAsync_AuthorizationCode_ValidPkceAndOpenIdScope_IssuesAccessRefreshAndIdTokens()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(PublicClientId, Arg.Any<CancellationToken>()).Returns(CreatePublicClient());
        _codeRepo.ConsumeAsync("auth-code-xyz", Arg.Any<CancellationToken>()).Returns(CreateAuthCode());
        _userRepo.GetByAggregateIdAsync(UserId, Arg.Any<CancellationToken>()).Returns(CreateUser());
        _refreshTokenRepo.CreateAsync(Arg.Any<OAuthRefreshTokenRecord>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<OAuthRefreshTokenRecord>());

        var result = await sut.ExchangeTokenAsync(new OAuthTokenRequest
        {
            GrantType = "authorization_code",
            ClientId = PublicClientId,
            Code = "auth-code-xyz",
            RedirectUri = RedirectUri,
            CodeVerifier = CodeVerifier
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.Success);
        result.TokenResponse.Should().NotBeNull();
        result.TokenResponse!.TokenType.Should().Be("Bearer");
        result.TokenResponse.ExpiresIn.Should().BeGreaterThan(0);
        result.TokenResponse.AccessToken.Should().NotBeNullOrWhiteSpace();
        result.TokenResponse.RefreshToken.Should().NotBeNullOrWhiteSpace();
        result.TokenResponse.IdToken.Should().NotBeNullOrWhiteSpace();
        result.TokenResponse.Scope.Should().Be("openid profile email");

        var idToken = new JwtSecurityTokenHandler().ReadJwtToken(result.TokenResponse.IdToken);
        idToken.Subject.Should().Be(UserId);
        idToken.Audiences.Should().Contain(PublicClientId);

        await _refreshTokenRepo.Received(1).CreateAsync(
            Arg.Is<OAuthRefreshTokenRecord>(r => r.ClientId == PublicClientId && r.UserId == UserId),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ExchangeTokenAsync_AuthorizationCode_WithoutOpenIdScope_OmitsIdToken()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(PublicClientId, Arg.Any<CancellationToken>()).Returns(CreatePublicClient());
        _codeRepo.ConsumeAsync("auth-code-xyz", Arg.Any<CancellationToken>())
            .Returns(CreateAuthCode(scopes: ["profile", "email"]));
        _userRepo.GetByAggregateIdAsync(UserId, Arg.Any<CancellationToken>()).Returns(CreateUser());
        _refreshTokenRepo.CreateAsync(Arg.Any<OAuthRefreshTokenRecord>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<OAuthRefreshTokenRecord>());

        var result = await sut.ExchangeTokenAsync(new OAuthTokenRequest
        {
            GrantType = "authorization_code",
            ClientId = PublicClientId,
            Code = "auth-code-xyz",
            RedirectUri = RedirectUri,
            CodeVerifier = CodeVerifier
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.Success);
        result.TokenResponse!.IdToken.Should().BeNull();
    }

    [Fact]
    public async Task ExchangeTokenAsync_AuthorizationCode_PkceMismatch_ReturnsInvalidGrant()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(PublicClientId, Arg.Any<CancellationToken>()).Returns(CreatePublicClient());
        _codeRepo.ConsumeAsync("auth-code-xyz", Arg.Any<CancellationToken>()).Returns(CreateAuthCode());

        var result = await sut.ExchangeTokenAsync(new OAuthTokenRequest
        {
            GrantType = "authorization_code",
            ClientId = PublicClientId,
            Code = "auth-code-xyz",
            RedirectUri = RedirectUri,
            CodeVerifier = "wrong-verifier-with-sufficient-length-1234567890"
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.InvalidGrant);
        result.Error.Should().Be("invalid_grant");
    }

    [Fact]
    public async Task ExchangeTokenAsync_AuthorizationCode_ExpiredOrConsumedCode_ReturnsInvalidGrant()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(PublicClientId, Arg.Any<CancellationToken>()).Returns(CreatePublicClient());
        _codeRepo.ConsumeAsync("expired-code", Arg.Any<CancellationToken>()).Returns((OAuthAuthorizationCodeRecord?)null);

        var result = await sut.ExchangeTokenAsync(new OAuthTokenRequest
        {
            GrantType = "authorization_code",
            ClientId = PublicClientId,
            Code = "expired-code",
            RedirectUri = RedirectUri,
            CodeVerifier = CodeVerifier
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.InvalidGrant);
        result.Error.Should().Be("invalid_grant");
    }

    [Fact]
    public async Task ExchangeTokenAsync_RefreshToken_Valid_RotatesTokenAndIssuesNewTokens()
    {
        var sut = CreateSut();
        const string rawRefreshToken = "refresh-token-raw-value";
        var existingRecord = new OAuthRefreshTokenRecord(
            Id: Guid.NewGuid(),
            TokenHash: OAuthCryptoHelper.HashSecretOrToken(rawRefreshToken),
            ClientId: PublicClientId,
            UserId: UserId,
            Scopes: ["openid", "profile"],
            ExpiresAt: DateTimeOffset.UtcNow.AddDays(10));

        _clientRepo.GetByClientIdAsync(PublicClientId, Arg.Any<CancellationToken>()).Returns(CreatePublicClient());
        _refreshTokenRepo.GetByTokenHashAsync(existingRecord.TokenHash, Arg.Any<CancellationToken>()).Returns(existingRecord);
        _userRepo.GetByAggregateIdAsync(UserId, Arg.Any<CancellationToken>()).Returns(CreateUser());
        _refreshTokenRepo.RotateAsync(existingRecord.Id, Arg.Any<OAuthRefreshTokenRecord>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<OAuthRefreshTokenRecord>());

        var result = await sut.ExchangeTokenAsync(new OAuthTokenRequest
        {
            GrantType = "refresh_token",
            ClientId = PublicClientId,
            RefreshToken = rawRefreshToken
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.Success);
        result.TokenResponse!.RefreshToken.Should().NotBeNullOrWhiteSpace().And.NotBe(rawRefreshToken);
        result.TokenResponse.AccessToken.Should().NotBeNullOrWhiteSpace();
        result.TokenResponse.IdToken.Should().NotBeNullOrWhiteSpace();

        await _refreshTokenRepo.Received(1).RotateAsync(
            existingRecord.Id,
            Arg.Any<OAuthRefreshTokenRecord>(),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ExchangeTokenAsync_RefreshToken_ReusedRevokedToken_RevokesChainAndReturnsInvalidGrant()
    {
        var sut = CreateSut();
        const string rawRefreshToken = "reused-refresh-token";
        var revokedRecord = new OAuthRefreshTokenRecord(
            Id: Guid.NewGuid(),
            TokenHash: OAuthCryptoHelper.HashSecretOrToken(rawRefreshToken),
            ClientId: PublicClientId,
            UserId: UserId,
            Scopes: ["openid"],
            ExpiresAt: DateTimeOffset.UtcNow.AddDays(10),
            RevokedAt: DateTimeOffset.UtcNow.AddMinutes(-5),
            ReplacedByTokenId: Guid.NewGuid());

        _clientRepo.GetByClientIdAsync(PublicClientId, Arg.Any<CancellationToken>()).Returns(CreatePublicClient());
        _refreshTokenRepo.GetByTokenHashAsync(revokedRecord.TokenHash, Arg.Any<CancellationToken>()).Returns(revokedRecord);

        var result = await sut.ExchangeTokenAsync(new OAuthTokenRequest
        {
            GrantType = "refresh_token",
            ClientId = PublicClientId,
            RefreshToken = rawRefreshToken
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.InvalidGrant);
        result.Error.Should().Be("invalid_grant");

        await _refreshTokenRepo.Received(1).RevokeAllForUserAsync(UserId, PublicClientId, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ExchangeTokenAsync_RefreshToken_Expired_ReturnsInvalidGrant()
    {
        var sut = CreateSut();
        const string rawRefreshToken = "expired-refresh-token";
        var expiredRecord = new OAuthRefreshTokenRecord(
            Id: Guid.NewGuid(),
            TokenHash: OAuthCryptoHelper.HashSecretOrToken(rawRefreshToken),
            ClientId: PublicClientId,
            UserId: UserId,
            Scopes: ["openid"],
            ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(-1));

        _clientRepo.GetByClientIdAsync(PublicClientId, Arg.Any<CancellationToken>()).Returns(CreatePublicClient());
        _refreshTokenRepo.GetByTokenHashAsync(expiredRecord.TokenHash, Arg.Any<CancellationToken>()).Returns(expiredRecord);

        var result = await sut.ExchangeTokenAsync(new OAuthTokenRequest
        {
            GrantType = "refresh_token",
            ClientId = PublicClientId,
            RefreshToken = rawRefreshToken
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.InvalidGrant);
        result.Error.Should().Be("invalid_grant");
    }

    [Fact]
    public async Task ExchangeTokenAsync_ClientCredentials_WithHttpBasicAuth_IssuesAccessTokenOnly()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ConfidentialClientId, Arg.Any<CancellationToken>()).Returns(CreateConfidentialClient());

        var basicCredentials = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{ConfidentialClientId}:{ClientSecret}"));

        var result = await sut.ExchangeTokenAsync(new OAuthTokenRequest
        {
            GrantType = "client_credentials",
            Scope = "api.read",
            AuthorizationHeader = $"Basic {basicCredentials}"
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.Success);
        result.UsedBasicAuth.Should().BeTrue();
        result.TokenResponse!.AccessToken.Should().NotBeNullOrWhiteSpace();
        result.TokenResponse.RefreshToken.Should().BeNull();
        result.TokenResponse.IdToken.Should().BeNull();
        result.TokenResponse.Scope.Should().Be("api.read");
    }

    [Fact]
    public async Task ExchangeTokenAsync_ConfidentialClient_WithFormBodyInvalidSecret_ReturnsInvalidClient()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ConfidentialClientId, Arg.Any<CancellationToken>()).Returns(CreateConfidentialClient());

        var result = await sut.ExchangeTokenAsync(new OAuthTokenRequest
        {
            GrantType = "client_credentials",
            ClientId = ConfidentialClientId,
            ClientSecret = "wrong-secret"
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.InvalidClient);
        result.Error.Should().Be("invalid_client");
    }

    [Fact]
    public async Task ExchangeTokenAsync_UnsupportedGrantType_ReturnsUnsupportedGrantType()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(PublicClientId, Arg.Any<CancellationToken>()).Returns(CreatePublicClient());

        var result = await sut.ExchangeTokenAsync(new OAuthTokenRequest
        {
            GrantType = "password",
            ClientId = PublicClientId
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.UnsupportedGrantType);
        result.Error.Should().Be("unsupported_grant_type");
    }

    [Fact]
    public async Task RevokeTokenAsync_RotatedRefreshToken_RevokesTokenAndInvalidatesChain()
    {
        var sut = CreateSut();
        const string rawRefreshToken = "rotated-refresh-token";
        var tokenRecord = new OAuthRefreshTokenRecord(
            Id: Guid.NewGuid(),
            TokenHash: OAuthCryptoHelper.HashSecretOrToken(rawRefreshToken),
            ClientId: PublicClientId,
            UserId: UserId,
            Scopes: ["openid"],
            ExpiresAt: DateTimeOffset.UtcNow.AddDays(5),
            ReplacedByTokenId: Guid.NewGuid());

        _clientRepo.GetByClientIdAsync(PublicClientId, Arg.Any<CancellationToken>()).Returns(CreatePublicClient());
        _refreshTokenRepo.GetByTokenHashAsync(tokenRecord.TokenHash, Arg.Any<CancellationToken>()).Returns(tokenRecord);

        var result = await sut.RevokeTokenAsync(new OAuthRevokeRequest
        {
            Token = rawRefreshToken,
            ClientId = PublicClientId
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.Success);
        await _refreshTokenRepo.Received(1).RevokeAsync(tokenRecord.Id, Arg.Any<DateTimeOffset?>(), Arg.Any<CancellationToken>());
        await _refreshTokenRepo.Received(1).RevokeAllForUserAsync(UserId, PublicClientId, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task RevokeTokenAsync_UnknownToken_ReturnsSuccessPerRfc7009()
    {
        var sut = CreateSut();
        _refreshTokenRepo.GetByTokenHashAsync(Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns((OAuthRefreshTokenRecord?)null);

        var result = await sut.RevokeTokenAsync(new OAuthRevokeRequest
        {
            Token = "non-existent-or-access-token"
        });

        result.Outcome.Should().Be(OAuthTokenOutcome.Success);
    }
}
