using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using IdentityService.Application.Interfaces;
using IdentityService.Application.Services;
using IdentityService.Core.DTOs;
using IdentityService.Core.Enums;
using IdentityService.Core.Interfaces;
using IdentityService.Core.Models;
using Xunit;

namespace IdentityService.UnitTests.Services;

public sealed class OAuthAuthorizationServiceTests
{
    private const string ValidClientId = "sms-web-ui";
    private const string ValidRedirectUri = "https://app.sms.local/callback";
    private const string ValidCodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    private const string ValidState = "xyz-state-123";

    private readonly IOAuthClientRepository _clientRepo = Substitute.For<IOAuthClientRepository>();
    private readonly IOAuthAuthorizationCodeRepository _codeRepo = Substitute.For<IOAuthAuthorizationCodeRepository>();
    private readonly IExternalIdentityProvider _externalIdp = Substitute.For<IExternalIdentityProvider>();
    private readonly IIdentityUserRepository _userRepo = Substitute.For<IIdentityUserRepository>();

    private OAuthAuthorizationService CreateSut() =>
        new(_clientRepo, _codeRepo, _externalIdp, _userRepo, NullLogger<OAuthAuthorizationService>.Instance);

    private static OAuthClientRecord CreateValidClient(
        bool isActive = true,
        IReadOnlyList<string>? grantTypes = null,
        IReadOnlyList<string>? allowedScopes = null,
        IReadOnlyList<string>? redirectUris = null) =>
        new(
            ClientId: ValidClientId,
            ClientName: "School Management System UI",
            ClientSecretHash: null,
            RedirectUris: redirectUris ?? [ValidRedirectUri],
            AllowedGrantTypes: grantTypes ?? ["authorization_code", "refresh_token"],
            AllowedScopes: allowedScopes ?? ["openid", "profile", "email"],
            IsConfidential: false,
            IsActive: isActive);

    private static OAuthAuthorizeRequest CreateValidRequest() =>
        new()
        {
            ResponseType = "code",
            ClientId = ValidClientId,
            RedirectUri = ValidRedirectUri,
            Scope = "openid profile",
            State = ValidState,
            CodeChallenge = ValidCodeChallenge,
            CodeChallengeMethod = "S256"
        };

    private static OAuthAuthorizeSubmitRequest CreateValidSubmitRequest(bool approve = true) =>
        new()
        {
            ResponseType = "code",
            ClientId = ValidClientId,
            RedirectUri = ValidRedirectUri,
            Scope = "openid profile",
            State = ValidState,
            CodeChallenge = ValidCodeChallenge,
            CodeChallengeMethod = "S256",
            Email = "dr.elena@academic.edu",
            Password = "SecurePassword123!",
            Approve = approve
        };

    private static IdentityUserRecord CreateValidUser() =>
        new(
            AggregateId: "staff-123",
            Username: "elena_r",
            Name: "Dr. Elena Rodriguez",
            Email: "dr.elena@academic.edu",
            Phone: "+1555123456");

    [Fact]
    public async Task AuthorizeAsync_WhenClientIdMissing_ReturnsInvalidClientOrRedirectUriWithoutRedirect()
    {
        var sut = CreateSut();
        var request = CreateValidRequest();
        request.ClientId = null;

        var result = await sut.AuthorizeAsync(request, null);

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.InvalidClientOrRedirectUri);
        result.Error.Should().Be("invalid_request");
        result.RedirectUrl.Should().BeNull();
    }

    [Fact]
    public async Task AuthorizeAsync_WhenClientUnknown_ReturnsInvalidClientOrRedirectUriWithoutRedirect()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns((OAuthClientRecord?)null);

        var result = await sut.AuthorizeAsync(CreateValidRequest(), null);

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.InvalidClientOrRedirectUri);
        result.Error.Should().Be("unauthorized_client");
        result.RedirectUrl.Should().BeNull();
    }

    [Fact]
    public async Task AuthorizeAsync_WhenClientInactive_ReturnsInvalidClientOrRedirectUriWithoutRedirect()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient(isActive: false));

        var result = await sut.AuthorizeAsync(CreateValidRequest(), null);

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.InvalidClientOrRedirectUri);
        result.Error.Should().Be("unauthorized_client");
        result.RedirectUrl.Should().BeNull();
    }

    [Fact]
    public async Task AuthorizeAsync_WhenRedirectUriMismatch_ReturnsInvalidClientOrRedirectUriWithoutRedirect()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());

        var request = CreateValidRequest();
        request.RedirectUri = "https://evil.example.com/callback";

        var result = await sut.AuthorizeAsync(request, null);

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.InvalidClientOrRedirectUri);
        result.Error.Should().Be("invalid_request");
        result.RedirectUrl.Should().BeNull();
    }

    [Fact]
    public async Task AuthorizeAsync_WhenGrantTypeNotAllowed_RedirectsUnauthorizedClientWithState()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient(grantTypes: ["client_credentials"]));

        var result = await sut.AuthorizeAsync(CreateValidRequest(), null);

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.RedirectError);
        result.Error.Should().Be("unauthorized_client");
        result.RedirectUrl.Should().StartWith(ValidRedirectUri);
        result.RedirectUrl.Should().Contain("error=unauthorized_client");
        result.RedirectUrl.Should().Contain($"state={ValidState}");
    }

    [Theory]
    [InlineData(null, "invalid_request")]
    [InlineData("token", "unsupported_response_type")]
    public async Task AuthorizeAsync_WhenResponseTypeInvalid_RedirectsExpectedErrorWithState(
        string? responseType,
        string expectedError)
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());

        var request = CreateValidRequest();
        request.ResponseType = responseType;

        var result = await sut.AuthorizeAsync(request, null);

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.RedirectError);
        result.Error.Should().Be(expectedError);
        result.RedirectUrl.Should().Contain($"error={expectedError}");
        result.RedirectUrl.Should().Contain($"state={ValidState}");
    }

    [Theory]
    [InlineData(null, "S256")]
    [InlineData("too-short", "S256")]
    [InlineData("invalid+chars/not=base64url!invalid+chars/not=base64url!", "S256")]
    [InlineData(ValidCodeChallenge, null)]
    [InlineData(ValidCodeChallenge, "plain")]
    public async Task AuthorizeAsync_WhenPkceMissingOrUnsupported_RedirectsInvalidRequestWithState(
        string? codeChallenge,
        string? codeChallengeMethod)
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());

        var request = CreateValidRequest();
        request.CodeChallenge = codeChallenge;
        request.CodeChallengeMethod = codeChallengeMethod;

        var result = await sut.AuthorizeAsync(request, null);

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.RedirectError);
        result.Error.Should().Be("invalid_request");
        result.RedirectUrl.Should().Contain("error=invalid_request");
        result.RedirectUrl.Should().Contain($"state={ValidState}");
    }

    [Fact]
    public async Task AuthorizeAsync_WhenScopeNotAllowed_RedirectsInvalidScopeWithState()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient(allowedScopes: ["openid", "profile"]));

        var request = CreateValidRequest();
        request.Scope = "openid admin:write";

        var result = await sut.AuthorizeAsync(request, null);

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.RedirectError);
        result.Error.Should().Be("invalid_scope");
        result.RedirectUrl.Should().Contain("error=invalid_scope");
        result.RedirectUrl.Should().Contain($"state={ValidState}");
    }

    [Fact]
    public async Task AuthorizeAsync_WhenValidAndUnauthenticated_ReturnsLoginRequiredPrompt()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());

        var request = CreateValidRequest();
        request.Scope = null; // Should default to client's allowed scopes

        var result = await sut.AuthorizeAsync(request, null);

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.LoginRequired);
        result.Prompt.Should().NotBeNull();
        result.Prompt!.ClientId.Should().Be(ValidClientId);
        result.Prompt.Scopes.Should().BeEquivalentTo(["openid", "profile", "email"]);
        result.Prompt.CodeChallenge.Should().Be(ValidCodeChallenge);
        result.Prompt.CodeChallengeMethod.Should().Be("S256");
    }

    [Fact]
    public async Task AuthorizeAsync_WhenAuthenticatedUserExists_IssuesCodeAndRedirects()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());
        var user = CreateValidUser();
        _userRepo.GetByNormalizedEmailAsync(user.Email.ToLowerInvariant(), Arg.Any<CancellationToken>())
            .Returns(user);

        var result = await sut.AuthorizeAsync(CreateValidRequest(), user.Email);

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.RedirectSuccess);
        result.AuthorizationCode.Should().NotBeNullOrWhiteSpace();
        result.RedirectUrl.Should().StartWith(ValidRedirectUri);
        result.RedirectUrl.Should().Contain($"code={Uri.EscapeDataString(result.AuthorizationCode!)}");
        result.RedirectUrl.Should().Contain($"state={ValidState}");

        await _codeRepo.Received(1).CreateAsync(
            Arg.Is<OAuthAuthorizationCodeRecord>(r =>
                r.Code == result.AuthorizationCode &&
                r.ClientId == ValidClientId &&
                r.UserId == user.AggregateId &&
                r.RedirectUri == ValidRedirectUri &&
                r.CodeChallenge == ValidCodeChallenge &&
                r.CodeChallengeMethod == "S256" &&
                r.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(4) &&
                r.ExpiresAt <= DateTimeOffset.UtcNow.AddMinutes(5).AddSeconds(5)),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task AuthorizeWithCredentialsAsync_WhenValid_AuthenticatesAndIssuesSingleUseCode()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());

        var user = CreateValidUser();
        _externalIdp.AuthenticateAsync(user.Email, "SecurePassword123!", Arg.Any<CancellationToken>())
            .Returns(ExternalAuthResult.Success(user.Email, "uid-123"));
        _userRepo.GetByNormalizedEmailAsync(user.Email.ToLowerInvariant(), Arg.Any<CancellationToken>())
            .Returns(user);

        var result = await sut.AuthorizeWithCredentialsAsync(CreateValidSubmitRequest());

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.RedirectSuccess);
        result.AuthorizationCode.Should().NotBeNullOrWhiteSpace();
        result.RedirectUrl.Should().Contain($"code={Uri.EscapeDataString(result.AuthorizationCode!)}");
        result.RedirectUrl.Should().Contain($"state={ValidState}");

        await _codeRepo.Received(1).CreateAsync(
            Arg.Is<OAuthAuthorizationCodeRecord>(r =>
                r.ClientId == ValidClientId &&
                r.UserId == user.AggregateId &&
                r.Scopes.SequenceEqual(new[] { "openid", "profile" })),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task AuthorizeWithCredentialsAsync_WhenUserDenies_RedirectsAccessDeniedWithoutCallingIdp()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());

        var result = await sut.AuthorizeWithCredentialsAsync(CreateValidSubmitRequest(approve: false));

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.RedirectError);
        result.Error.Should().Be("access_denied");
        result.RedirectUrl.Should().Contain("error=access_denied");
        result.RedirectUrl.Should().Contain($"state={ValidState}");

        await _externalIdp.DidNotReceive().AuthenticateAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>());
        await _codeRepo.DidNotReceive().CreateAsync(Arg.Any<OAuthAuthorizationCodeRecord>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task AuthorizeWithCredentialsAsync_WhenInvalidCredentials_ReturnsAuthenticationFailed()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());

        _externalIdp.AuthenticateAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ExternalAuthResult.Failed(AuthFailureReason.InvalidCredentials, "Wrong password."));

        var result = await sut.AuthorizeWithCredentialsAsync(CreateValidSubmitRequest());

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.AuthenticationFailed);
        result.Error.Should().Be(AuthFailureReason.InvalidCredentials.ToString());
        await _codeRepo.DidNotReceive().CreateAsync(Arg.Any<OAuthAuthorizationCodeRecord>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task AuthorizeWithCredentialsAsync_WhenUserDisabled_RedirectsAccessDeniedWithState()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());

        _externalIdp.AuthenticateAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ExternalAuthResult.Failed(AuthFailureReason.UserDisabled, "User is disabled."));

        var result = await sut.AuthorizeWithCredentialsAsync(CreateValidSubmitRequest());

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.RedirectError);
        result.Error.Should().Be("access_denied");
        result.RedirectUrl.Should().Contain("error=access_denied");
        result.RedirectUrl.Should().Contain($"state={ValidState}");
    }

    [Fact]
    public async Task AuthorizeWithCredentialsAsync_WhenIdpUnavailable_ReturnsProviderUnavailable()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());

        _externalIdp.AuthenticateAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ExternalAuthResult.Failed(AuthFailureReason.ProviderUnavailable, "IdP down."));

        var result = await sut.AuthorizeWithCredentialsAsync(CreateValidSubmitRequest());

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.ProviderUnavailable);
        result.Error.Should().Be("server_error");
    }

    [Fact]
    public async Task AuthorizeWithCredentialsAsync_WhenUserNotInIdentityDb_RedirectsAccessDenied()
    {
        var sut = CreateSut();
        _clientRepo.GetByClientIdAsync(ValidClientId, Arg.Any<CancellationToken>())
            .Returns(CreateValidClient());

        _externalIdp.AuthenticateAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(ExternalAuthResult.Success("dr.elena@academic.edu", "uid-123"));
        _userRepo.GetByNormalizedEmailAsync("dr.elena@academic.edu", Arg.Any<CancellationToken>())
            .Returns((IdentityUserRecord?)null);

        var result = await sut.AuthorizeWithCredentialsAsync(CreateValidSubmitRequest());

        result.Outcome.Should().Be(OAuthAuthorizeOutcome.RedirectError);
        result.Error.Should().Be("access_denied");
        result.RedirectUrl.Should().Contain("error=access_denied");
        result.RedirectUrl.Should().Contain($"state={ValidState}");
    }
}
