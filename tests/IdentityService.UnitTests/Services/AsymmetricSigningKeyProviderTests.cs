using System.Security.Cryptography;
using FluentAssertions;
using Microsoft.Extensions.Options;
using IdentityService.Application.Services;
using IdentityService.Core.Configuration;
using Xunit;

namespace IdentityService.UnitTests.Services;

public sealed class AsymmetricSigningKeyProviderTests
{
    [Fact]
    public void DefaultOptions_GeneratesRS256KeyWithJwks()
    {
        var options = Options.Create(new JwtOptions());
        using var sut = new AsymmetricSigningKeyProvider(options);

        sut.Algorithm.Should().Be("RS256");
        sut.KeyId.Should().NotBeNullOrWhiteSpace();
        sut.GetValidationKeys().Should().ContainSingle();

        var jwks = sut.GetJwks();
        jwks.Keys.Should().ContainSingle();
        var key = jwks.Keys[0];
        key.Kty.Should().Be("RSA");
        key.Use.Should().Be("sig");
        key.Alg.Should().Be("RS256");
        key.Kid.Should().Be(sut.KeyId);
        key.N.Should().NotBeNullOrWhiteSpace();
        key.E.Should().NotBeNullOrWhiteSpace();
        key.Crv.Should().BeNull();
        key.X.Should().BeNull();
        key.Y.Should().BeNull();
    }

    [Fact]
    public void ES256Options_GeneratesECKeyWithJwks()
    {
        var options = Options.Create(new JwtOptions { SigningAlgorithm = "ES256" });
        using var sut = new AsymmetricSigningKeyProvider(options);

        sut.Algorithm.Should().Be("ES256");
        sut.KeyId.Should().NotBeNullOrWhiteSpace();

        var jwks = sut.GetJwks();
        var key = jwks.Keys.Should().ContainSingle().Subject;
        key.Kty.Should().Be("EC");
        key.Use.Should().Be("sig");
        key.Alg.Should().Be("ES256");
        key.Kid.Should().Be(sut.KeyId);
        key.Crv.Should().Be("P-256");
        key.X.Should().NotBeNullOrWhiteSpace();
        key.Y.Should().NotBeNullOrWhiteSpace();
        key.N.Should().BeNull();
        key.E.Should().BeNull();
    }

    [Fact]
    public void PrivateKeyPem_LoadsConfiguredRsaKeyAndDeterministicKid()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportPkcs8PrivateKeyPem();

        var options = Options.Create(new JwtOptions
        {
            SigningAlgorithm = "RS256",
            PrivateKeyPem = pem.Replace("\n", "\\n", StringComparison.Ordinal)
        });

        using var sut1 = new AsymmetricSigningKeyProvider(options);
        using var sut2 = new AsymmetricSigningKeyProvider(options);

        sut1.KeyId.Should().Be(sut2.KeyId);
        sut1.GetJwks().Keys[0].N.Should().Be(sut2.GetJwks().Keys[0].N);
    }

    [Fact]
    public void ExplicitKeyId_OverridesDerivedThumbprint()
    {
        var options = Options.Create(new JwtOptions
        {
            KeyId = "custom-key-2026"
        });

        using var sut = new AsymmetricSigningKeyProvider(options);

        sut.KeyId.Should().Be("custom-key-2026");
        sut.GetJwks().Keys[0].Kid.Should().Be("custom-key-2026");
    }

    [Fact]
    public void MissingPrivateKeyPath_ThrowsFileNotFoundException()
    {
        var options = Options.Create(new JwtOptions
        {
            PrivateKeyPath = "/nonexistent/path/to/private.pem"
        });

        var act = () => new AsymmetricSigningKeyProvider(options);
        act.Should().Throw<FileNotFoundException>();
    }
}
