using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using FluentAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using NSubstitute;
using IdentityService.API.Controllers;
using IdentityService.Application.Interfaces;
using IdentityService.Application.Services;
using IdentityService.Core.Configuration;
using IdentityService.Core.DTOs;
using Xunit;

namespace IdentityService.UnitTests.Controllers;

public sealed class OidcEndpointsTests
{
    [Fact]
    public void GetOpenIdConfiguration_ReturnsExpectedMetadata()
    {
        var jwtOptions = Options.Create(new JwtOptions
        {
            Issuer = "https://identity.example.com/",
            Audience = "https://app.example.com"
        });
        using var keyProvider = new AsymmetricSigningKeyProvider(jwtOptions);
        var controller = new WellKnownController(jwtOptions, keyProvider);

        var result = controller.GetOpenIdConfiguration().Should().BeOfType<OkObjectResult>().Subject;
        var doc = result.Value.Should().BeOfType<OidcDiscoveryDocument>().Subject;

        doc.Issuer.Should().Be("https://identity.example.com/");
        doc.AuthorizationEndpoint.Should().Be("https://identity.example.com/oauth/authorize");
        doc.TokenEndpoint.Should().Be("https://identity.example.com/oauth/token");
        doc.RevocationEndpoint.Should().Be("https://identity.example.com/oauth/revoke");
        doc.JwksUri.Should().Be("https://identity.example.com/.well-known/jwks.json");
        doc.UserinfoEndpoint.Should().Be("https://identity.example.com/oauth/userinfo");
        doc.ResponseTypesSupported.Should().Contain("code");
        doc.GrantTypesSupported.Should().Contain(["authorization_code", "refresh_token"]);
        doc.ScopesSupported.Should().Contain(["openid", "profile", "email", "offline_access"]);
        doc.IdTokenSigningAlgValuesSupported.Should().ContainSingle().Which.Should().Be("RS256");
        doc.CodeChallengeMethodsSupported.Should().Contain("S256");
    }

    [Fact]
    public void GetOAuthAuthorizationServerMetadata_MatchesOpenIdConfiguration()
    {
        var jwtOptions = Options.Create(new JwtOptions
        {
            Issuer = "http://localhost:8080",
            SigningAlgorithm = "ES256"
        });
        using var keyProvider = new AsymmetricSigningKeyProvider(jwtOptions);
        var controller = new WellKnownController(jwtOptions, keyProvider);

        var oidc = controller.GetOpenIdConfiguration().Should().BeOfType<OkObjectResult>().Subject.Value.Should().BeOfType<OidcDiscoveryDocument>().Subject;
        var oauth = controller.GetOAuthAuthorizationServerMetadata().Should().BeOfType<OkObjectResult>().Subject.Value.Should().BeOfType<OidcDiscoveryDocument>().Subject;

        oauth.Should().BeEquivalentTo(oidc);
        oauth.IdTokenSigningAlgValuesSupported.Should().ContainSingle().Which.Should().Be("ES256");
    }

    [Fact]
    public void GetJwks_ReturnsActivePublicKey()
    {
        var jwtOptions = Options.Create(new JwtOptions());
        using var keyProvider = new AsymmetricSigningKeyProvider(jwtOptions);
        var controller = new WellKnownController(jwtOptions, keyProvider);

        var result = controller.GetJwks().Should().BeOfType<OkObjectResult>().Subject;
        var jwks = result.Value.Should().BeOfType<JwksResponse>().Subject;

        jwks.Keys.Should().ContainSingle();
        jwks.Keys[0].Kid.Should().Be(keyProvider.KeyId);
        jwks.Keys[0].Alg.Should().Be("RS256");
    }

    [Fact]
    public void UserInfo_WithValidClaims_ReturnsUserClaims()
    {
        var authService = Substitute.For<IOAuthAuthorizationService>();
        var tokenService = Substitute.For<IOAuthTokenService>();
        var controller = new OAuthController(authService, tokenService)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext
                {
                    User = new ClaimsPrincipal(new ClaimsIdentity(
                    [
                        new Claim(JwtRegisteredClaimNames.Sub, "staff-42"),
                        new Claim("email", "ada@school.edu"),
                        new Claim("name", "Ada Lovelace"),
                        new Claim("preferred_username", "ada_l")
                    ], "Bearer"))
                }
            }
        };

        var result = controller.UserInfo().Should().BeOfType<OkObjectResult>().Subject;
        var userInfo = result.Value.Should().BeOfType<OAuthUserInfoResponse>().Subject;

        userInfo.Sub.Should().Be("staff-42");
        userInfo.Email.Should().Be("ada@school.edu");
        userInfo.Name.Should().Be("Ada Lovelace");
        userInfo.PreferredUsername.Should().Be("ada_l");
    }

    [Fact]
    public void UserInfo_WithoutSubjectClaim_Returns401Unauthorized()
    {
        var authService = Substitute.For<IOAuthAuthorizationService>();
        var tokenService = Substitute.For<IOAuthTokenService>();
        var controller = new OAuthController(authService, tokenService)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext
                {
                    User = new ClaimsPrincipal(new ClaimsIdentity())
                }
            }
        };

        var result = controller.UserInfo().Should().BeOfType<UnauthorizedObjectResult>().Subject;
        var error = result.Value.Should().BeOfType<ErrorResponse>().Subject;
        error.Error.Should().Be("invalid_token");
    }
}
