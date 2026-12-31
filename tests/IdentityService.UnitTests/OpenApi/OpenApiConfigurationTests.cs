using FluentAssertions;
using Microsoft.OpenApi;
using IdentityService.API.OpenApi;
using IdentityService.Core.Configuration;
using Xunit;

namespace IdentityService.UnitTests.OpenApi;

public sealed class OpenApiConfigurationTests
{
    [Fact]
    public void ApplyDocumentMetadata_ConfiguresBearerAndOAuth2SecuritySchemes()
    {
        var document = new OpenApiDocument();
        var jwtOptions = new JwtOptions { Issuer = "https://identity.sms.local/" };

        OpenApiConfigurationExtensions.ApplyDocumentMetadata(document, jwtOptions);

        document.Info.Title.Should().Be("Identity Service API");
        document.Info.Version.Should().Be("v1");
        document.Info.Description.Should().Contain("OAuth 2.0");
        document.Info.Description.Should().Contain("deprecated");

        document.Components.Should().NotBeNull();
        document.Components!.SecuritySchemes.Should().ContainKey(OpenApiConfigurationExtensions.BearerSchemeId);
        document.Components.SecuritySchemes.Should().ContainKey(OpenApiConfigurationExtensions.OAuth2SchemeId);

        var oauthScheme = document.Components.SecuritySchemes![OpenApiConfigurationExtensions.OAuth2SchemeId];
        oauthScheme.Type.Should().Be(SecuritySchemeType.OAuth2);
        oauthScheme.Flows.Should().NotBeNull();

        oauthScheme.Flows!.AuthorizationCode.Should().NotBeNull();
        oauthScheme.Flows.AuthorizationCode!.AuthorizationUrl.Should().Be(new Uri("https://identity.sms.local/oauth/authorize"));
        oauthScheme.Flows.AuthorizationCode.TokenUrl.Should().Be(new Uri("https://identity.sms.local/oauth/token"));
        oauthScheme.Flows.AuthorizationCode.RefreshUrl.Should().Be(new Uri("https://identity.sms.local/oauth/token"));
        oauthScheme.Flows.AuthorizationCode.Scopes.Should().ContainKeys("openid", "profile", "email", "offline_access");

        oauthScheme.Flows.ClientCredentials.Should().NotBeNull();
        oauthScheme.Flows.ClientCredentials!.TokenUrl.Should().Be(new Uri("https://identity.sms.local/oauth/token"));
        oauthScheme.Flows.ClientCredentials.Scopes.Should().ContainKeys("openid", "profile", "email");
    }

    [Fact]
    public void ApplyDocumentMetadata_WithBlankIssuer_ThrowsInvalidOperationException()
    {
        var document = new OpenApiDocument();

        var act = () => OpenApiConfigurationExtensions.ApplyDocumentMetadata(document, new JwtOptions { Issuer = "   " });

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*Jwt:Issuer*");
    }

    [Fact]
    public void ApplyOperationMetadata_MarksLegacyLoginDeprecated()
    {
        var document = new OpenApiDocument();
        OpenApiConfigurationExtensions.ApplyDocumentMetadata(document, new JwtOptions());
        var operation = new OpenApiOperation { Description = "Original description." };

        OpenApiConfigurationExtensions.ApplyOperationMetadata(
            operation,
            document,
            "POST",
            "api/v1/auth/login",
            hasAuthorize: false,
            hasAllowAnonymous: true);

        operation.Deprecated.Should().BeTrue();
        operation.Description.Should().Contain("DEPRECATED:");
        operation.Description.Should().Contain("docs/oauth2-migration-guide.md");
        operation.Description.Should().Contain("Original description.");
        operation.Security.Should().BeNull();
    }

    [Fact]
    public void ApplyOperationMetadata_AddsBearerSecurityForProtectedEndpointsOnly()
    {
        var document = new OpenApiDocument();
        OpenApiConfigurationExtensions.ApplyDocumentMetadata(document, new JwtOptions());

        var protectedOp = new OpenApiOperation();
        OpenApiConfigurationExtensions.ApplyOperationMetadata(
            protectedOp,
            document,
            "GET",
            "oauth/userinfo",
            hasAuthorize: true,
            hasAllowAnonymous: false);

        protectedOp.Deprecated.Should().BeFalse();
        protectedOp.Security.Should().ContainSingle();

        var anonymousOp = new OpenApiOperation();
        OpenApiConfigurationExtensions.ApplyOperationMetadata(
            anonymousOp,
            document,
            "GET",
            ".well-known/jwks.json",
            hasAuthorize: false,
            hasAllowAnonymous: true);

        anonymousOp.Security.Should().BeNull();
    }
}
