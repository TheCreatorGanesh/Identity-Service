using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Primitives;
using NSubstitute;
using IdentityService.API.Controllers;
using IdentityService.Application.Interfaces;
using IdentityService.Core.DTOs;
using Xunit;

namespace IdentityService.UnitTests.Controllers;

public sealed class OAuthTokenControllerTests
{
    private static OAuthController CreateController(
        IOAuthTokenService tokenService,
        string contentType = "application/x-www-form-urlencoded",
        Dictionary<string, StringValues>? formValues = null,
        string? authorizationHeader = null)
    {
        var httpContext = new DefaultHttpContext();
        httpContext.Request.ContentType = contentType;
        if (formValues is not null)
        {
            httpContext.Request.Form = new FormCollection(formValues);
        }

        if (!string.IsNullOrEmpty(authorizationHeader))
        {
            httpContext.Request.Headers.Authorization = authorizationHeader;
        }

        return new OAuthController(Substitute.For<IOAuthAuthorizationService>(), tokenService)
        {
            ControllerContext = new ControllerContext { HttpContext = httpContext }
        };
    }

    [Fact]
    public async Task Token_WithValidFormRequest_Returns200WithNoStoreHeaders()
    {
        var tokenService = Substitute.For<IOAuthTokenService>();
        tokenService.ExchangeTokenAsync(Arg.Any<OAuthTokenRequest>(), Arg.Any<CancellationToken>())
            .Returns(new OAuthTokenResult(
                OAuthTokenOutcome.Success,
                TokenResponse: new OAuthTokenResponse
                {
                    AccessToken = "jwt-access-token",
                    TokenType = "Bearer",
                    ExpiresIn = 3600,
                    RefreshToken = "refresh-123",
                    Scope = "openid"
                }));

        var controller = CreateController(tokenService, formValues: new Dictionary<string, StringValues>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = "sms-web-ui",
            ["code"] = "code-123"
        });

        var result = (await controller.Token(CancellationToken.None)).Should().BeOfType<OkObjectResult>().Subject;
        var payload = result.Value.Should().BeOfType<OAuthTokenResponse>().Subject;
        payload.AccessToken.Should().Be("jwt-access-token");
        controller.Response.Headers.CacheControl.ToString().Should().Be("no-store");
        controller.Response.Headers.Pragma.ToString().Should().Be("no-cache");
    }

    [Fact]
    public async Task Token_WithNonFormContentType_Returns400InvalidRequest()
    {
        var tokenService = Substitute.For<IOAuthTokenService>();
        var controller = CreateController(tokenService, contentType: "application/json");

        var result = (await controller.Token(CancellationToken.None)).Should().BeOfType<BadRequestObjectResult>().Subject;
        var error = result.Value.Should().BeOfType<OAuthErrorResponse>().Subject;
        error.Error.Should().Be("invalid_request");
    }

    [Fact]
    public async Task Token_WhenInvalidClientWithBasicAuth_Returns401WithWwwAuthenticate()
    {
        var tokenService = Substitute.For<IOAuthTokenService>();
        tokenService.ExchangeTokenAsync(Arg.Any<OAuthTokenRequest>(), Arg.Any<CancellationToken>())
            .Returns(new OAuthTokenResult(
                OAuthTokenOutcome.InvalidClient,
                Error: "invalid_client",
                ErrorDescription: "Invalid client credentials.",
                UsedBasicAuth: true));

        var controller = CreateController(
            tokenService,
            formValues: new Dictionary<string, StringValues> { ["grant_type"] = "client_credentials" },
            authorizationHeader: "Basic YmFkOmNyZWRz");

        var result = (await controller.Token(CancellationToken.None)).Should().BeOfType<UnauthorizedObjectResult>().Subject;
        var error = result.Value.Should().BeOfType<OAuthErrorResponse>().Subject;
        error.Error.Should().Be("invalid_client");
        controller.Response.Headers.WWWAuthenticate.ToString().Should().Contain("Basic");
    }

    [Fact]
    public async Task Revoke_WithValidFormRequest_Returns200()
    {
        var tokenService = Substitute.For<IOAuthTokenService>();
        tokenService.RevokeTokenAsync(Arg.Any<OAuthRevokeRequest>(), Arg.Any<CancellationToken>())
            .Returns(new OAuthRevokeResult(OAuthTokenOutcome.Success));

        var controller = CreateController(tokenService, formValues: new Dictionary<string, StringValues>
        {
            ["token"] = "refresh-123"
        });

        var result = await controller.Revoke(CancellationToken.None);
        result.Should().BeOfType<OkResult>();
    }

    [Fact]
    public async Task Revoke_WithNonFormContentType_Returns400InvalidRequest()
    {
        var tokenService = Substitute.For<IOAuthTokenService>();
        var controller = CreateController(tokenService, contentType: "application/json");

        var result = (await controller.Revoke(CancellationToken.None)).Should().BeOfType<BadRequestObjectResult>().Subject;
        var error = result.Value.Should().BeOfType<OAuthErrorResponse>().Subject;
        error.Error.Should().Be("invalid_request");
    }
}
