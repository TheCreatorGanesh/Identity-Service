using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using IdentityService.Application.Interfaces;
using IdentityService.Core.Configuration;
using IdentityService.Core.DTOs;

namespace IdentityService.Application.Services;

/// <summary>
/// Manages asymmetric signing keys (RS256 / ES256) for JWT issuance and JWKS publication.
/// Loads a configured PEM private key or generates an ephemeral key pair on startup.
/// </summary>
public sealed class AsymmetricSigningKeyProvider : ISigningKeyProvider, IDisposable
{
    private readonly RSA? _rsa;
    private readonly ECDsa? _ecdsa;
    private readonly SecurityKey _signingKey;
    private readonly SigningCredentials _signingCredentials;
    private readonly JsonWebKeyDto _publicJwk;

    public string KeyId { get; }
    public string Algorithm { get; }

    public AsymmetricSigningKeyProvider(IOptions<JwtOptions> jwtOptions)
    {
        var options = jwtOptions.Value;
        Algorithm = options.SigningAlgorithm;

        var pem = ResolvePrivateKeyPem(options);

        if (Algorithm == "RS256")
        {
            if (pem != null)
            {
                _rsa = RSA.Create();
                _rsa.ImportFromPem(pem);
            }
            else
            {
                _rsa = RSA.Create(2048);
            }

            var rsaParams = _rsa.ExportParameters(includePrivateParameters: false);
            KeyId = ResolveKeyId(options.KeyId, _rsa.ExportSubjectPublicKeyInfo());

            var rsaKey = new RsaSecurityKey(_rsa) { KeyId = KeyId };
            _signingKey = rsaKey;
            _signingCredentials = new SigningCredentials(rsaKey, SecurityAlgorithms.RsaSha256);
            _publicJwk = new JsonWebKeyDto
            {
                Kty = "RSA",
                Use = "sig",
                Alg = "RS256",
                Kid = KeyId,
                N = Base64UrlEncoder.Encode(rsaParams.Modulus!),
                E = Base64UrlEncoder.Encode(rsaParams.Exponent!)
            };
        }
        else if (Algorithm == "ES256")
        {
            if (pem != null)
            {
                _ecdsa = ECDsa.Create();
                _ecdsa.ImportFromPem(pem);
            }
            else
            {
                _ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            }

            var ecParams = _ecdsa.ExportParameters(includePrivateParameters: false);
            KeyId = ResolveKeyId(options.KeyId, _ecdsa.ExportSubjectPublicKeyInfo());

            var ecdsaKey = new ECDsaSecurityKey(_ecdsa) { KeyId = KeyId };
            _signingKey = ecdsaKey;
            _signingCredentials = new SigningCredentials(ecdsaKey, SecurityAlgorithms.EcdsaSha256);
            _publicJwk = new JsonWebKeyDto
            {
                Kty = "EC",
                Use = "sig",
                Alg = "ES256",
                Kid = KeyId,
                Crv = "P-256",
                X = Base64UrlEncoder.Encode(ecParams.Q.X!),
                Y = Base64UrlEncoder.Encode(ecParams.Q.Y!)
            };
        }
        else
        {
            throw new InvalidOperationException($"Unsupported signing algorithm '{Algorithm}'.");
        }
    }

    public SigningCredentials GetSigningCredentials() => _signingCredentials;

    public IReadOnlyList<SecurityKey> GetValidationKeys() => [_signingKey];

    public JwksResponse GetJwks() => new() { Keys = [_publicJwk] };

    public void Dispose()
    {
        _rsa?.Dispose();
        _ecdsa?.Dispose();
    }

    private static string? ResolvePrivateKeyPem(JwtOptions options)
    {
        if (!string.IsNullOrWhiteSpace(options.PrivateKeyPem))
        {
            return options.PrivateKeyPem.Replace("\\n", "\n", StringComparison.Ordinal);
        }

        if (!string.IsNullOrWhiteSpace(options.PrivateKeyPath))
        {
            if (!File.Exists(options.PrivateKeyPath))
            {
                throw new FileNotFoundException(
                    $"Configured JWT private key file was not found at '{options.PrivateKeyPath}'.",
                    options.PrivateKeyPath);
            }

            return File.ReadAllText(options.PrivateKeyPath);
        }

        return null;
    }

    private static string ResolveKeyId(string? configuredKeyId, byte[] subjectPublicKeyInfo)
    {
        if (!string.IsNullOrWhiteSpace(configuredKeyId))
        {
            return configuredKeyId.Trim();
        }

        var hash = SHA256.HashData(subjectPublicKeyInfo);
        return Base64UrlEncoder.Encode(hash, 0, 16);
    }
}
