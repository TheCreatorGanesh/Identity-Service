using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using FluentAssertions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using IdentityService.Application.Services;
using IdentityService.Core.Configuration;
using IdentityService.Core.Models;
using Xunit;

namespace IdentityService.UnitTests.Services;

public sealed class JwtTokenGeneratorTests
{
    [Fact]
    public void GenerateToken_MintsRequiredClaims_WithRS256AndKid()
    {
        var options = Options.Create(new JwtOptions
        {
            Key = "SuperSecretKeyForAuthTestingJwtMinting123!",
            Issuer = "http://localhost:8080",
            Audience = "http://localhost:4200"
        });

        using var signingKeyProvider = new AsymmetricSigningKeyProvider(options);
        var sut = new JwtTokenGenerator(options, signingKeyProvider);

        var user = new IdentityUserRecord(
            AggregateId: "staff-aggregate-99",
            Username: "erodriguez_staff",
            Name: "Dr. Elena Rodriguez",
            Email: "e.rodriguez@academic.edu",
            Phone: "+1 (555) 019-2834"
        );

        var (tokenString, expiresInSeconds) = sut.GenerateToken(user, rememberMe: false);

        tokenString.Should().NotBeNullOrWhiteSpace();
        expiresInSeconds.Should().BeInRange(3500, 3600);

        var handler = new JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(tokenString);

        jwt.Issuer.Should().Be("http://localhost:8080");
        jwt.Audiences.Should().Contain("http://localhost:4200");
        jwt.Header.Alg.Should().Be(SecurityAlgorithms.RsaSha256);
        jwt.Header.Kid.Should().Be(signingKeyProvider.KeyId);

        jwt.Claims.Should().Contain(c => c.Type == JwtRegisteredClaimNames.Sub && c.Value == "staff-aggregate-99");
        jwt.Claims.Should().Contain(c => c.Type == "email" && c.Value == "e.rodriguez@academic.edu");
        jwt.Claims.Should().Contain(c => c.Type == "preferred_username" && c.Value == "erodriguez_staff");

        // Verify signature using ONLY public key from JWKS
        var jwk = signingKeyProvider.GetJwks().Keys.Single();
        using var publicRsa = RSA.Create();
        publicRsa.ImportParameters(new RSAParameters
        {
            Modulus = Base64UrlEncoder.DecodeBytes(jwk.N!),
            Exponent = Base64UrlEncoder.DecodeBytes(jwk.E!)
        });

        var validationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = "http://localhost:8080",
            ValidateAudience = true,
            ValidAudience = "http://localhost:4200",
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new RsaSecurityKey(publicRsa) { KeyId = jwk.Kid }
        };

        var principal = handler.ValidateToken(tokenString, validationParameters, out var validatedToken);
        validatedToken.Should().NotBeNull();
        principal.FindFirstValue(ClaimTypes.NameIdentifier).Should().Be("staff-aggregate-99");
    }

    [Fact]
    public void GenerateToken_WithES256_SignsWithES256AndVerifiesAgainstJwks()
    {
        var options = Options.Create(new JwtOptions
        {
            Key = "SuperSecretKeyForAuthTestingJwtMinting123!",
            Issuer = "http://localhost:8080",
            Audience = "http://localhost:4200",
            SigningAlgorithm = "ES256"
        });

        using var signingKeyProvider = new AsymmetricSigningKeyProvider(options);
        var sut = new JwtTokenGenerator(options, signingKeyProvider);

        var user = new IdentityUserRecord("staff-2", "jdoe", "Jane Doe", "jdoe@example.com", "555-0100");
        var (tokenString, _) = sut.GenerateToken(user, rememberMe: false);

        var handler = new JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(tokenString);

        jwt.Header.Alg.Should().Be(SecurityAlgorithms.EcdsaSha256);
        jwt.Header.Kid.Should().Be(signingKeyProvider.KeyId);

        var jwk = signingKeyProvider.GetJwks().Keys.Single();
        using var publicEc = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = Base64UrlEncoder.DecodeBytes(jwk.X!),
                Y = Base64UrlEncoder.DecodeBytes(jwk.Y!)
            }
        });

        var validationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = "http://localhost:8080",
            ValidateAudience = true,
            ValidAudience = "http://localhost:4200",
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new ECDsaSecurityKey(publicEc) { KeyId = jwk.Kid }
        };

        var principal = handler.ValidateToken(tokenString, validationParameters, out _);
        principal.FindFirstValue(ClaimTypes.NameIdentifier).Should().Be("staff-2");
    }

    [Fact]
    public void GenerateToken_WithRememberMe_SetsExtendedExpiry()
    {
        var options = Options.Create(new JwtOptions
        {
            Key = "SuperSecretKeyForAuthTestingJwtMinting123!",
            Issuer = "http://localhost:8080",
            Audience = "http://localhost:4200"
        });

        using var signingKeyProvider = new AsymmetricSigningKeyProvider(options);
        var sut = new JwtTokenGenerator(options, signingKeyProvider);

        var user = new IdentityUserRecord("staff-1", "user", "User", "user@example.com", "123");

        var (_, expiresInSeconds) = sut.GenerateToken(user, rememberMe: true);

        // 168 hours = 604800 seconds
        expiresInSeconds.Should().BeInRange(604000, 604800);
    }
}
