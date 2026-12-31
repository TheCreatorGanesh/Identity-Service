using Asp.Versioning;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using IdentityService.Application.Interfaces;
using IdentityService.Core.Configuration;
using IdentityService.Core.DTOs;

namespace IdentityService.API.Controllers;

/// <summary>
/// OpenID Connect Discovery 1.0, RFC 8414 OAuth 2.0 Authorization Server Metadata,
/// and RFC 7517 JSON Web Key Set (JWKS) endpoints.
/// </summary>
[ApiController]
[ApiVersionNeutral]
[AllowAnonymous]
[Route(".well-known")]
[Produces("application/json")]
public sealed class WellKnownController(
    IOptions<JwtOptions> jwtOptions,
    ISigningKeyProvider signingKeyProvider
) : ControllerBase
{
    private static readonly string[] ResponseTypesSupported = ["code"];
    private static readonly string[] GrantTypesSupported = ["authorization_code", "refresh_token", "client_credentials"];
    private static readonly string[] ScopesSupported = ["openid", "profile", "email", "offline_access"];
    private static readonly string[] SubjectTypesSupported = ["public"];
    private static readonly string[] TokenEndpointAuthMethodsSupported = ["client_secret_post", "client_secret_basic", "none"];
    private static readonly string[] CodeChallengeMethodsSupported = ["S256"];
    private static readonly string[] ClaimsSupported = ["sub", "email", "name", "preferred_username"];

    /// <summary>
    /// OpenID Connect Discovery 1.0 metadata endpoint (GET /.well-known/openid-configuration).
    /// </summary>
    [HttpGet("openid-configuration")]
    [ProducesResponseType(typeof(OidcDiscoveryDocument), StatusCodes.Status200OK)]
    public IActionResult GetOpenIdConfiguration() => Ok(BuildDiscoveryDocument());

    /// <summary>
    /// RFC 8414 OAuth 2.0 Authorization Server Metadata endpoint (GET /.well-known/oauth-authorization-server).
    /// </summary>
    [HttpGet("oauth-authorization-server")]
    [ProducesResponseType(typeof(OidcDiscoveryDocument), StatusCodes.Status200OK)]
    public IActionResult GetOAuthAuthorizationServerMetadata() => Ok(BuildDiscoveryDocument());

    /// <summary>
    /// RFC 7517 JSON Web Key Set (JWKS) endpoint publishing active public keys (GET /.well-known/jwks.json).
    /// </summary>
    [HttpGet("jwks.json")]
    [ProducesResponseType(typeof(JwksResponse), StatusCodes.Status200OK)]
    public IActionResult GetJwks() => Ok(signingKeyProvider.GetJwks());

    private OidcDiscoveryDocument BuildDiscoveryDocument()
    {
        var issuer = jwtOptions.Value.Issuer;
        var baseUri = issuer.TrimEnd('/');

        return new OidcDiscoveryDocument
        {
            Issuer = issuer,
            AuthorizationEndpoint = $"{baseUri}/oauth/authorize",
            TokenEndpoint = $"{baseUri}/oauth/token",
            RevocationEndpoint = $"{baseUri}/oauth/revoke",
            JwksUri = $"{baseUri}/.well-known/jwks.json",
            UserinfoEndpoint = $"{baseUri}/oauth/userinfo",
            ResponseTypesSupported = ResponseTypesSupported,
            GrantTypesSupported = GrantTypesSupported,
            ScopesSupported = ScopesSupported,
            SubjectTypesSupported = SubjectTypesSupported,
            IdTokenSigningAlgValuesSupported = [signingKeyProvider.Algorithm],
            TokenEndpointAuthMethodsSupported = TokenEndpointAuthMethodsSupported,
            CodeChallengeMethodsSupported = CodeChallengeMethodsSupported,
            ClaimsSupported = ClaimsSupported
        };
    }
}
