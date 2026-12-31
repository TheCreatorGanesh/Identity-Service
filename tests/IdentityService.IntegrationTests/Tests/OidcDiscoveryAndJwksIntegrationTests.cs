using System.Buffers.Text;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Npgsql;
using IdentityService.Application.Services;
using IdentityService.Core.Configuration;
using IdentityService.Core.DTOs;
using IdentityService.Core.Models;
using IdentityService.Infrastructure.Persistence;
using IdentityService.Infrastructure.Repositories;
using IdentityService.IntegrationTests.Fixtures;
using Xunit;

namespace IdentityService.IntegrationTests.Tests;

public sealed class OidcDiscoveryAndJwksIntegrationTests : IClassFixture<RunningApiFixture>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly RunningApiFixture _fixture;
    private readonly List<string> _createdClientIds = [];
    private string? _postgresConnectionString;
    private bool _canSeedClients;

    public OidcDiscoveryAndJwksIntegrationTests(RunningApiFixture fixture)
    {
        _fixture = fixture;
    }

    public async Task InitializeAsync()
    {
        if (!_fixture.IsServiceAvailable)
        {
            return;
        }

        var connStr = Environment.GetEnvironmentVariable("ConnectionStrings__PostgreSQL")
            ?? "Host=localhost;Port=5432;Database=IdentityManagement;Username=postgres;Password=postgres";

        try
        {
            await using var conn = new NpgsqlConnection(connStr);
            await conn.OpenAsync();
            _postgresConnectionString = connStr;
            _canSeedClients = true;
        }
        catch
        {
            _canSeedClients = false;
        }
    }

    public async Task DisposeAsync()
    {
        if (!_canSeedClients || string.IsNullOrEmpty(_postgresConnectionString) || _createdClientIds.Count == 0)
        {
            return;
        }

        try
        {
            await using var conn = new NpgsqlConnection(_postgresConnectionString);
            await conn.OpenAsync();
            await using var cmd = new NpgsqlCommand("DELETE FROM oauth_clients WHERE client_id = ANY(@Ids);", conn);
            cmd.Parameters.AddWithValue("@Ids", _createdClientIds.ToArray());
            await cmd.ExecuteNonQueryAsync();
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    [Fact]
    public async Task DiscoveryDocuments_ReturnCompleteMatchingMetadata()
    {
        if (!_fixture.IsServiceAvailable)
        {
            return;
        }

        var oidcResponse = await _fixture.HttpClient.GetAsync(".well-known/openid-configuration");
        var oauthResponse = await _fixture.HttpClient.GetAsync(".well-known/oauth-authorization-server");

        oidcResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        oauthResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var oidcDoc = JsonSerializer.Deserialize<OidcDiscoveryDocument>(
            await oidcResponse.Content.ReadAsStringAsync(), JsonOptions);
        var oauthDoc = JsonSerializer.Deserialize<OidcDiscoveryDocument>(
            await oauthResponse.Content.ReadAsStringAsync(), JsonOptions);

        oidcDoc.Should().NotBeNull();
        oauthDoc.Should().NotBeNull();
        oauthDoc.Should().BeEquivalentTo(oidcDoc);

        oidcDoc!.Issuer.Should().NotBeNullOrWhiteSpace();
        oidcDoc.AuthorizationEndpoint.Should().EndWith("/oauth/authorize");
        oidcDoc.TokenEndpoint.Should().EndWith("/oauth/token");
        oidcDoc.RevocationEndpoint.Should().EndWith("/oauth/revoke");
        oidcDoc.JwksUri.Should().EndWith("/.well-known/jwks.json");
        oidcDoc.UserinfoEndpoint.Should().EndWith("/oauth/userinfo");
        oidcDoc.ResponseTypesSupported.Should().Contain("code");
        oidcDoc.GrantTypesSupported.Should().Contain(["authorization_code", "refresh_token", "client_credentials"]);
        oidcDoc.ScopesSupported.Should().Contain(["openid", "profile", "email", "offline_access"]);
        oidcDoc.SubjectTypesSupported.Should().Contain("public");
        oidcDoc.IdTokenSigningAlgValuesSupported.Should().NotBeEmpty();
        oidcDoc.TokenEndpointAuthMethodsSupported.Should().Contain(["client_secret_post", "client_secret_basic", "none"]);
        oidcDoc.CodeChallengeMethodsSupported.Should().Contain("S256");
        oidcDoc.ClaimsSupported.Should().Contain(["sub", "email", "name", "preferred_username"]);
    }

    [Fact]
    public async Task Jwks_ReturnsValidAsymmetricPublicKey()
    {
        if (!_fixture.IsServiceAvailable)
        {
            return;
        }

        var response = await _fixture.HttpClient.GetAsync(".well-known/jwks.json");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var raw = await response.Content.ReadAsStringAsync();
        using var jsonDoc = JsonDocument.Parse(raw);
        jsonDoc.RootElement.TryGetProperty("keys", out var keysElement).Should().BeTrue();
        keysElement.GetArrayLength().Should().BeGreaterThanOrEqualTo(1);

        var firstKey = keysElement[0];
        var kty = firstKey.GetProperty("kty").GetString();
        kty.Should().BeOneOf("RSA", "EC");
        firstKey.GetProperty("kid").GetString().Should().NotBeNullOrWhiteSpace();
        firstKey.GetProperty("use").GetString().Should().Be("sig");
        firstKey.GetProperty("alg").GetString().Should().NotBeNullOrWhiteSpace();

        if (kty == "RSA")
        {
            firstKey.GetProperty("n").GetString().Should().NotBeNullOrWhiteSpace();
            firstKey.GetProperty("e").GetString().Should().NotBeNullOrWhiteSpace();
        }
        else
        {
            firstKey.GetProperty("crv").GetString().Should().NotBeNullOrWhiteSpace();
            firstKey.GetProperty("x").GetString().Should().NotBeNullOrWhiteSpace();
            firstKey.GetProperty("y").GetString().Should().NotBeNullOrWhiteSpace();
        }
    }

    [Fact]
    public async Task ClientCredentialsToken_SignatureVerifiesAgainstPublishedJwks()
    {
        if (!_fixture.IsServiceAvailable || !_canSeedClients)
        {
            return;
        }

        var clientId = $"it-jwks-{Guid.NewGuid():N}";
        var clientSecret = $"it-secret-{Guid.NewGuid():N}";
        await SeedClientAsync(new OAuthClientRecord(
            ClientId: clientId,
            ClientName: "JWKS Verification Confidential Client",
            ClientSecretHash: OAuthCryptoHelper.HashSecretOrToken(clientSecret),
            RedirectUris: ["https://api.sms.local/callback"],
            AllowedGrantTypes: ["client_credentials"],
            AllowedScopes: ["openid", "profile"],
            IsConfidential: true,
            IsActive: true));

        // 1. Fetch discovery and JWKS
        var discoveryResp = await _fixture.HttpClient.GetAsync(".well-known/openid-configuration");
        discoveryResp.StatusCode.Should().Be(HttpStatusCode.OK);
        var discovery = JsonSerializer.Deserialize<OidcDiscoveryDocument>(
            await discoveryResp.Content.ReadAsStringAsync(), JsonOptions)!;

        var jwksResp = await _fixture.HttpClient.GetAsync(".well-known/jwks.json");
        jwksResp.StatusCode.Should().Be(HttpStatusCode.OK);
        var jwks = new JsonWebKeySet(await jwksResp.Content.ReadAsStringAsync());

        // 2. Request client_credentials token
        using var tokenReq = new HttpRequestMessage(HttpMethod.Post, "oauth/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["scope"] = "openid"
            })
        };
        tokenReq.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}")));

        var tokenResp = await _fixture.HttpClient.SendAsync(tokenReq);
        tokenResp.StatusCode.Should().Be(HttpStatusCode.OK);
        var tokenPayload = JsonSerializer.Deserialize<OAuthTokenResponse>(
            await tokenResp.Content.ReadAsStringAsync(), JsonOptions)!;

        // 3. Validate JWT signature using JWKS keys only
        var handler = new JwtSecurityTokenHandler();
        var jwt = handler.ReadJwtToken(tokenPayload.AccessToken);
        jwt.Header.Kid.Should().NotBeNullOrWhiteSpace();
        jwks.GetSigningKeys().Should().Contain(k => k.KeyId == jwt.Header.Kid);

        var validationParams = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = discovery.Issuer,
            ValidateAudience = false,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = jwks.GetSigningKeys()
        };

        handler.ValidateToken(tokenPayload.AccessToken, validationParams, out var validatedToken);
        validatedToken.Should().NotBeNull();
    }

    [Fact]
    public async Task AuthorizeGet_AndDeny_FollowRfc6749Semantics()
    {
        if (!_fixture.IsServiceAvailable || !_canSeedClients)
        {
            return;
        }

        // Unknown client returns 400 (no redirect)
        var badClientResp = await _fixture.HttpClient.GetAsync(
            "oauth/authorize?response_type=code&client_id=unknown-client&redirect_uri=https://app.sms.local/callback");
        badClientResp.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        var clientId = $"it-authz-{Guid.NewGuid():N}";
        const string redirectUri = "https://app.sms.local/callback";
        await SeedClientAsync(new OAuthClientRecord(
            ClientId: clientId,
            ClientName: "Authorize Prompt Test Client",
            ClientSecretHash: null,
            RedirectUris: [redirectUri],
            AllowedGrantTypes: ["authorization_code"],
            AllowedScopes: ["openid", "profile"],
            IsConfidential: false,
            IsActive: true));

        var codeVerifier = OAuthCryptoHelper.GenerateOpaqueToken() + OAuthCryptoHelper.GenerateOpaqueToken();
        var codeChallenge = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));

        // Valid GET /oauth/authorize returns 200 login prompt
        var promptResp = await _fixture.HttpClient.GetAsync(
            $"oauth/authorize?response_type=code&client_id={Uri.EscapeDataString(clientId)}" +
            $"&redirect_uri={Uri.EscapeDataString(redirectUri)}&scope=openid%20profile" +
            $"&state=prompt-state&code_challenge={Uri.EscapeDataString(codeChallenge)}&code_challenge_method=S256");
        promptResp.StatusCode.Should().Be(HttpStatusCode.OK);
        var prompt = JsonSerializer.Deserialize<OAuthAuthorizePromptResponse>(
            await promptResp.Content.ReadAsStringAsync(), JsonOptions);
        prompt.Should().NotBeNull();
        prompt!.ClientId.Should().Be(clientId);

        // Explicit deny returns 302 with error=access_denied and preserved state
        using var noRedirectClient = new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        })
        {
            BaseAddress = _fixture.HttpClient.BaseAddress,
            Timeout = TimeSpan.FromSeconds(15)
        };

        var denyResp = await noRedirectClient.PostAsync("oauth/authorize/deny", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["scope"] = "openid profile",
            ["state"] = "deny-state-123",
            ["code_challenge"] = codeChallenge,
            ["code_challenge_method"] = "S256"
        }));

        denyResp.StatusCode.Should().Be(HttpStatusCode.Found);
        denyResp.Headers.Location.Should().NotBeNull();
        denyResp.Headers.Location!.Query.Should().Contain("error=access_denied");
        denyResp.Headers.Location.Query.Should().Contain("state=deny-state-123");
    }

    [Fact]
    public async Task UserInfo_WithoutBearerToken_Returns401Unauthorized()
    {
        if (!_fixture.IsServiceAvailable)
        {
            return;
        }

        var response = await _fixture.HttpClient.GetAsync("oauth/userinfo");
        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task OpenApiDocument_DocumentsOAuth2SchemesAndDeprecatesLegacyLogin()
    {
        if (!_fixture.IsServiceAvailable)
        {
            return;
        }

        var response = await _fixture.HttpClient.GetAsync("openapi/v1.json");
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            // OpenAPI endpoint is mapped only in Development environment
            return;
        }

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        var raw = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(raw);
        var root = doc.RootElement;

        var schemes = root.GetProperty("components").GetProperty("securitySchemes");
        schemes.TryGetProperty("BearerAuth", out _).Should().BeTrue();
        schemes.TryGetProperty("OAuth2", out var oauth2).Should().BeTrue();
        oauth2.GetProperty("flows").TryGetProperty("authorizationCode", out _).Should().BeTrue();
        oauth2.GetProperty("flows").TryGetProperty("clientCredentials", out _).Should().BeTrue();

        var paths = root.GetProperty("paths");
        paths.TryGetProperty("/oauth/authorize", out _).Should().BeTrue();
        paths.TryGetProperty("/oauth/token", out _).Should().BeTrue();
        paths.TryGetProperty("/oauth/revoke", out _).Should().BeTrue();
        paths.TryGetProperty("/oauth/userinfo", out _).Should().BeTrue();
        paths.TryGetProperty("/.well-known/openid-configuration", out _).Should().BeTrue();
        paths.TryGetProperty("/.well-known/jwks.json", out _).Should().BeTrue();

        var loginPost = paths.GetProperty("/api/v1/auth/login").GetProperty("post");
        loginPost.GetProperty("deprecated").GetBoolean().Should().BeTrue();
    }

    private async Task SeedClientAsync(OAuthClientRecord client)
    {
        var options = Options.Create(new AuthAppSettings
        {
            ConnectionStrings = new ConnectionStringsOptions { PostgreSQL = _postgresConnectionString! }
        });
        var repo = new PostgresOAuthClientRepository(
            new NpgsqlConnectionFactory(options),
            NullLogger<PostgresOAuthClientRepository>.Instance);

        await repo.CreateAsync(client);
        _createdClientIds.Add(client.ClientId);
    }
}
