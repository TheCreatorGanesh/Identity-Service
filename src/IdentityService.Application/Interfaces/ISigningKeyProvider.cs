using Microsoft.IdentityModel.Tokens;
using IdentityService.Core.DTOs;

namespace IdentityService.Application.Interfaces;

/// <summary>
/// Provides asymmetric signing credentials, validation keys, and JWKS public key metadata.
/// </summary>
public interface ISigningKeyProvider
{
    /// <summary>
    /// Active key identifier (kid) embedded in issued JWT headers and JWKS.
    /// </summary>
    string KeyId { get; }

    /// <summary>
    /// Active JWS signing algorithm ("RS256" or "ES256").
    /// </summary>
    string Algorithm { get; }

    /// <summary>
    /// Signing credentials containing the private key and kid for minting JWTs.
    /// </summary>
    SigningCredentials GetSigningCredentials();

    /// <summary>
    /// Public security keys used to validate issued JWT signatures.
    /// </summary>
    IReadOnlyList<SecurityKey> GetValidationKeys();

    /// <summary>
    /// Public JSON Web Key Set (JWKS) for publishing at /.well-known/jwks.json.
    /// </summary>
    JwksResponse GetJwks();
}
