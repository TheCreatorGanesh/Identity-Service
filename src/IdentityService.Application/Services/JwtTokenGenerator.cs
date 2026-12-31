using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using IdentityService.Application.Interfaces;
using IdentityService.Core.Configuration;
using IdentityService.Core.Models;

namespace IdentityService.Application.Services;

/// <summary>
/// ASP.NET Core JWT token generator minting sub and email claims with asymmetric signing and kid header.
/// </summary>
public sealed class JwtTokenGenerator : IJwtTokenGenerator
{
    private readonly JwtOptions _jwtOptions;
    private readonly ISigningKeyProvider _signingKeyProvider;

    public JwtTokenGenerator(IOptions<JwtOptions> jwtOptions, ISigningKeyProvider signingKeyProvider)
    {
        _jwtOptions = jwtOptions.Value;
        _signingKeyProvider = signingKeyProvider;
    }

    public (string TokenString, int ExpiresInSeconds) GenerateToken(IdentityUserRecord user, bool rememberMe)
    {
        var claims = BuildUserClaims(user);
        var expires = DateTime.UtcNow.AddHours(rememberMe ? 168 : 1);
        return CreateSignedToken(claims, _jwtOptions.Audience, expires);
    }

    public (string TokenString, int ExpiresInSeconds) GenerateOAuthAccessToken(
        IdentityUserRecord user,
        string clientId,
        IReadOnlyList<string> scopes)
    {
        var claims = BuildUserClaims(user);
        claims.Add(new Claim("client_id", clientId));
        if (scopes.Count > 0)
        {
            claims.Add(new Claim("scope", string.Join(' ', scopes)));
        }

        var expires = DateTime.UtcNow.AddHours(1);
        return CreateSignedToken(claims, _jwtOptions.Audience, expires);
    }

    public string GenerateIdToken(
        IdentityUserRecord user,
        string clientId,
        IReadOnlyList<string> scopes)
    {
        var now = DateTimeOffset.UtcNow;
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.AggregateId),
            new(JwtRegisteredClaimNames.Iat, now.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N"))
        };

        if (scopes.Contains("email", StringComparer.Ordinal))
        {
            claims.Add(new Claim("email", user.Email));
        }

        if (scopes.Contains("profile", StringComparer.Ordinal))
        {
            claims.Add(new Claim("name", user.Name));
            claims.Add(new Claim("preferred_username", user.Username));
        }

        var expires = DateTime.UtcNow.AddHours(1);
        var (tokenString, _) = CreateSignedToken(claims, clientId, expires);
        return tokenString;
    }

    public (string TokenString, int ExpiresInSeconds) GenerateClientCredentialsToken(
        OAuthClientRecord client,
        IReadOnlyList<string> scopes)
    {
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, client.ClientId),
            new("client_id", client.ClientId),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N"))
        };

        if (scopes.Count > 0)
        {
            claims.Add(new Claim("scope", string.Join(' ', scopes)));
        }

        var expires = DateTime.UtcNow.AddHours(1);
        return CreateSignedToken(claims, _jwtOptions.Audience, expires);
    }

    private static List<Claim> BuildUserClaims(IdentityUserRecord user) =>
        [
            new(JwtRegisteredClaimNames.Sub, user.AggregateId),
            new(ClaimTypes.NameIdentifier, user.AggregateId),
            new(ClaimTypes.Name, user.Username),
            new(ClaimTypes.Email, user.Email),
            new("email", user.Email),
            new("name", user.Name),
            new("preferred_username", user.Username)
        ];

    private (string TokenString, int ExpiresInSeconds) CreateSignedToken(
        IEnumerable<Claim> claims,
        string audience,
        DateTime expires)
    {
        var tokenHandler = new JwtSecurityTokenHandler();
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(claims),
            Expires = expires,
            Issuer = _jwtOptions.Issuer,
            Audience = audience,
            SigningCredentials = _signingKeyProvider.GetSigningCredentials()
        };

        var token = tokenHandler.CreateToken(tokenDescriptor);
        var tokenString = tokenHandler.WriteToken(token);
        var expiresInSeconds = Math.Max(0, (int)(expires - DateTime.UtcNow).TotalSeconds);

        return (tokenString, expiresInSeconds);
    }
}
