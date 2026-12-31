using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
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

public sealed class OAuthTokenIntegrationTests : IClassFixture<RunningApiFixture>, IAsyncLifetime
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly RunningApiFixture _fixture;
    private readonly List<string> _createdClientIds = [];
    private string? _postgresConnectionString;
    private bool _canSeedClients;

    public OAuthTokenIntegrationTests(RunningApiFixture fixture)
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
    public async Task WellKnownDiscovery_AdvertisesTokenAndRevocationEndpoints()
    {
        if (!_fixture.IsServiceAvailable)
        {
            return;
        }

        var response = await _fixture.HttpClient.GetAsync(".well-known/openid-configuration");
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var body = await response.Content.ReadAsStringAsync();
        var doc = JsonSerializer.Deserialize<OidcDiscoveryDocument>(body, JsonOptions);
        doc.Should().NotBeNull();
        doc!.TokenEndpoint.Should().EndWith("/oauth/token");
        doc.RevocationEndpoint.Should().EndWith("/oauth/revoke");
        doc.GrantTypesSupported.Should().Contain(["authorization_code", "refresh_token", "client_credentials"]);
    }

    [Fact]
    public async Task Token_WithNonFormContentType_Returns400InvalidRequest()
    {
        if (!_fixture.IsServiceAvailable)
        {
            return;
        }

        using var content = new StringContent("{}", Encoding.UTF8, "application/json");
        var response = await _fixture.HttpClient.PostAsync("oauth/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var error = JsonSerializer.Deserialize<OAuthErrorResponse>(await response.Content.ReadAsStringAsync(), JsonOptions);
        error.Should().NotBeNull();
        error!.Error.Should().Be("invalid_request");
    }

    [Fact]
    public async Task Token_WithUnknownClient_Returns401InvalidClient()
    {
        if (!_fixture.IsServiceAvailable)
        {
            return;
        }

        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = "non-existent-client-id",
            ["client_secret"] = "invalid-secret"
        });

        var response = await _fixture.HttpClient.PostAsync("oauth/token", content);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        var error = JsonSerializer.Deserialize<OAuthErrorResponse>(await response.Content.ReadAsStringAsync(), JsonOptions);
        error.Should().NotBeNull();
        error!.Error.Should().Be("invalid_client");
    }

    [Fact]
    public async Task Revoke_WithUnknownToken_Returns200PerRfc7009()
    {
        if (!_fixture.IsServiceAvailable)
        {
            return;
        }

        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = "unknown-or-stateless-token"
        });

        var response = await _fixture.HttpClient.PostAsync("oauth/revoke", content);
        response.StatusCode.Should().Be(HttpStatusCode.OK);
    }

    [Fact]
    public async Task AuthorizationCode_RefreshRotation_ReuseDetection_AndRevocation_EndToEnd()
    {
        if (!_fixture.IsServiceAvailable || !_canSeedClients)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(_fixture.TestEmail) || string.IsNullOrWhiteSpace(_fixture.TestPassword))
        {
            return;
        }

        var clientId = $"it-public-{Guid.NewGuid():N}";
        const string redirectUri = "https://app.sms.local/callback";
        await SeedClientAsync(new OAuthClientRecord(
            ClientId: clientId,
            ClientName: "Integration Test Public Client",
            ClientSecretHash: null,
            RedirectUris: [redirectUri],
            AllowedGrantTypes: ["authorization_code", "refresh_token"],
            AllowedScopes: ["openid", "profile", "email"],
            IsConfidential: false,
            IsActive: true));

        var codeVerifier = OAuthCryptoHelper.GenerateOpaqueToken() + OAuthCryptoHelper.GenerateOpaqueToken();
        var codeChallenge = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));

        // Step 1: Authorize with credentials (without following redirect)
        using var noRedirectClient = CreateNoRedirectClient();
        using var authForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["scope"] = "openid profile email",
            ["state"] = "it-state-1",
            ["code_challenge"] = codeChallenge,
            ["code_challenge_method"] = "S256",
            ["email"] = _fixture.TestEmail,
            ["password"] = _fixture.TestPassword
        });

        var authResponse = await noRedirectClient.PostAsync("oauth/authorize", authForm);
        authResponse.StatusCode.Should().Be(HttpStatusCode.Found);
        var location = authResponse.Headers.Location!;
        var code = ExtractQueryParam(location, "code");
        code.Should().NotBeNullOrWhiteSpace();

        // Step 2: PKCE mismatch fails with invalid_grant
        using var badPkceForm = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = clientId,
            ["code"] = code!,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = "wrong-verifier-with-sufficient-length-1234567890"
        });
        var badPkceResp = await _fixture.HttpClient.PostAsync("oauth/token", badPkceForm);
        badPkceResp.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var badPkceError = JsonSerializer.Deserialize<OAuthErrorResponse>(await badPkceResp.Content.ReadAsStringAsync(), JsonOptions);
        badPkceError!.Error.Should().Be("invalid_grant");

        // Re-issue a fresh code because ConsumeAsync is single-use
        var authResponse2 = await noRedirectClient.PostAsync("oauth/authorize", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["scope"] = "openid profile email",
            ["state"] = "it-state-2",
            ["code_challenge"] = codeChallenge,
            ["code_challenge_method"] = "S256",
            ["email"] = _fixture.TestEmail,
            ["password"] = _fixture.TestPassword
        }));
        authResponse2.StatusCode.Should().Be(HttpStatusCode.Found);
        var validCode = ExtractQueryParam(authResponse2.Headers.Location!, "code")!;

        // Step 3: Exchange authorization_code for access_token, refresh_token, id_token
        var tokenResp = await _fixture.HttpClient.PostAsync("oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = clientId,
            ["code"] = validCode,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = codeVerifier
        }));
        tokenResp.StatusCode.Should().Be(HttpStatusCode.OK);
        tokenResp.Headers.CacheControl?.NoStore.Should().BeTrue();

        var tokens = JsonSerializer.Deserialize<OAuthTokenResponse>(await tokenResp.Content.ReadAsStringAsync(), JsonOptions)!;
        tokens.TokenType.Should().Be("Bearer");
        tokens.AccessToken.Should().NotBeNullOrWhiteSpace();
        tokens.RefreshToken.Should().NotBeNullOrWhiteSpace();
        tokens.IdToken.Should().NotBeNullOrWhiteSpace();

        // Step 4: Call /oauth/userinfo with issued access_token
        using var userInfoReq = new HttpRequestMessage(HttpMethod.Get, "oauth/userinfo");
        userInfoReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.AccessToken);
        var userInfoResp = await _fixture.HttpClient.SendAsync(userInfoReq);
        userInfoResp.StatusCode.Should().Be(HttpStatusCode.OK);

        // Step 5: Rotate refresh_token
        var refreshResp = await _fixture.HttpClient.PostAsync("oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = clientId,
            ["refresh_token"] = tokens.RefreshToken!
        }));
        refreshResp.StatusCode.Should().Be(HttpStatusCode.OK);
        var rotatedTokens = JsonSerializer.Deserialize<OAuthTokenResponse>(await refreshResp.Content.ReadAsStringAsync(), JsonOptions)!;
        rotatedTokens.RefreshToken.Should().NotBeNullOrWhiteSpace().And.NotBe(tokens.RefreshToken);

        // Step 6: Reuse of old refresh_token triggers chain revocation
        var reuseResp = await _fixture.HttpClient.PostAsync("oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = clientId,
            ["refresh_token"] = tokens.RefreshToken!
        }));
        reuseResp.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        // Step 7: The rotated token is now also invalidated by reuse detection
        var postReuseResp = await _fixture.HttpClient.PostAsync("oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = clientId,
            ["refresh_token"] = rotatedTokens.RefreshToken!
        }));
        postReuseResp.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        // Step 8: Revoke endpoint succeeds (and subsequent refresh with revoked token fails)
        var revokeResp = await _fixture.HttpClient.PostAsync("oauth/revoke", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = rotatedTokens.RefreshToken!,
            ["token_type_hint"] = "refresh_token",
            ["client_id"] = clientId
        }));
        revokeResp.StatusCode.Should().Be(HttpStatusCode.OK);

        var postRevokeRefresh = await _fixture.HttpClient.PostAsync("oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = clientId,
            ["refresh_token"] = rotatedTokens.RefreshToken!
        }));
        postRevokeRefresh.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Revoke_ActiveRefreshToken_PreventsSubsequentRefresh()
    {
        if (!_fixture.IsServiceAvailable || !_canSeedClients)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(_fixture.TestEmail) || string.IsNullOrWhiteSpace(_fixture.TestPassword))
        {
            return;
        }

        var clientId = $"it-revoke-{Guid.NewGuid():N}";
        const string redirectUri = "https://app.sms.local/callback";
        await SeedClientAsync(new OAuthClientRecord(
            ClientId: clientId,
            ClientName: "Integration Test Revocation Client",
            ClientSecretHash: null,
            RedirectUris: [redirectUri],
            AllowedGrantTypes: ["authorization_code", "refresh_token"],
            AllowedScopes: ["openid", "profile", "email"],
            IsConfidential: false,
            IsActive: true));

        var codeVerifier = OAuthCryptoHelper.GenerateOpaqueToken() + OAuthCryptoHelper.GenerateOpaqueToken();
        var codeChallenge = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));

        using var noRedirectClient = CreateNoRedirectClient();
        var authResp = await noRedirectClient.PostAsync("oauth/authorize", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["scope"] = "openid profile email",
            ["state"] = "it-revoke-state",
            ["code_challenge"] = codeChallenge,
            ["code_challenge_method"] = "S256",
            ["email"] = _fixture.TestEmail,
            ["password"] = _fixture.TestPassword
        }));
        authResp.StatusCode.Should().Be(HttpStatusCode.Found);
        var code = ExtractQueryParam(authResp.Headers.Location!, "code")!;

        var tokenResp = await _fixture.HttpClient.PostAsync("oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = clientId,
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = codeVerifier
        }));
        tokenResp.StatusCode.Should().Be(HttpStatusCode.OK);
        var tokens = JsonSerializer.Deserialize<OAuthTokenResponse>(await tokenResp.Content.ReadAsStringAsync(), JsonOptions)!;

        var revokeResp = await _fixture.HttpClient.PostAsync("oauth/revoke", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = tokens.RefreshToken!,
            ["token_type_hint"] = "refresh_token",
            ["client_id"] = clientId
        }));
        revokeResp.StatusCode.Should().Be(HttpStatusCode.OK);

        var refreshAfterRevoke = await _fixture.HttpClient.PostAsync("oauth/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = clientId,
            ["refresh_token"] = tokens.RefreshToken!
        }));
        refreshAfterRevoke.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        var error = JsonSerializer.Deserialize<OAuthErrorResponse>(await refreshAfterRevoke.Content.ReadAsStringAsync(), JsonOptions);
        error.Should().NotBeNull();
        error!.Error.Should().Be("invalid_grant");
    }

    [Fact]
    public async Task ClientCredentials_WithBasicAuth_IssuesAccessToken()
    {
        if (!_fixture.IsServiceAvailable || !_canSeedClients)
        {
            return;
        }

        var clientId = $"it-conf-{Guid.NewGuid():N}";
        const string clientSecret = "integration-secret-value-456";
        await SeedClientAsync(new OAuthClientRecord(
            ClientId: clientId,
            ClientName: "Integration Test Confidential Client",
            ClientSecretHash: OAuthCryptoHelper.HashSecretOrToken(clientSecret),
            RedirectUris: ["https://api.sms.local/callback"],
            AllowedGrantTypes: ["client_credentials"],
            AllowedScopes: ["api.read", "api.write"],
            IsConfidential: true,
            IsActive: true));

        using var req = new HttpRequestMessage(HttpMethod.Post, "oauth/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["scope"] = "api.read"
            })
        };
        var basicCreds = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}"));
        req.Headers.Authorization = new AuthenticationHeaderValue("Basic", basicCreds);

        var resp = await _fixture.HttpClient.SendAsync(req);
        resp.StatusCode.Should().Be(HttpStatusCode.OK);
        var token = JsonSerializer.Deserialize<OAuthTokenResponse>(await resp.Content.ReadAsStringAsync(), JsonOptions)!;
        token.AccessToken.Should().NotBeNullOrWhiteSpace();
        token.TokenType.Should().Be("Bearer");
        token.RefreshToken.Should().BeNull();
        token.IdToken.Should().BeNull();
        token.Scope.Should().Be("api.read");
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

    private HttpClient CreateNoRedirectClient() =>
        new(new HttpClientHandler
        {
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        })
        {
            BaseAddress = _fixture.HttpClient.BaseAddress,
            Timeout = TimeSpan.FromSeconds(15)
        };

    private static string? ExtractQueryParam(Uri uri, string key)
    {
        var query = uri.Query.TrimStart('?');
        foreach (var part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var kv = part.Split('=', 2);
            if (kv.Length == 2 && string.Equals(Uri.UnescapeDataString(kv[0]), key, StringComparison.Ordinal))
            {
                return Uri.UnescapeDataString(kv[1]);
            }
        }
        return null;
    }
}
