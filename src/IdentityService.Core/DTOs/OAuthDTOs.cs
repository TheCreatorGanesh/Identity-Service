using System.Text.Json.Serialization;

namespace IdentityService.Core.DTOs;

/// <summary>
/// Represents an OAuth 2.0 Authorization Request (RFC 6749 Section 4.1.1 + RFC 7636 PKCE).
/// </summary>
public sealed class OAuthAuthorizeRequest
{
    [JsonPropertyName("response_type")]
    public string? ResponseType { get; set; }

    [JsonPropertyName("client_id")]
    public string? ClientId { get; set; }

    [JsonPropertyName("redirect_uri")]
    public string? RedirectUri { get; set; }

    [JsonPropertyName("scope")]
    public string? Scope { get; set; }

    [JsonPropertyName("state")]
    public string? State { get; set; }

    [JsonPropertyName("code_challenge")]
    public string? CodeChallenge { get; set; }

    [JsonPropertyName("code_challenge_method")]
    public string? CodeChallengeMethod { get; set; }
}

/// <summary>
/// Represents an OAuth 2.0 Authorization credential submission (POST /oauth/authorize).
/// </summary>
public sealed class OAuthAuthorizeSubmitRequest
{
    [JsonPropertyName("response_type")]
    public string? ResponseType { get; set; }

    [JsonPropertyName("client_id")]
    public string? ClientId { get; set; }

    [JsonPropertyName("redirect_uri")]
    public string? RedirectUri { get; set; }

    [JsonPropertyName("scope")]
    public string? Scope { get; set; }

    [JsonPropertyName("state")]
    public string? State { get; set; }

    [JsonPropertyName("code_challenge")]
    public string? CodeChallenge { get; set; }

    [JsonPropertyName("code_challenge_method")]
    public string? CodeChallengeMethod { get; set; }

    [JsonPropertyName("email")]
    public string? Email { get; set; }

    [JsonPropertyName("password")]
    public string? Password { get; set; }

    public OAuthAuthorizeRequest ToAuthorizeRequest() => new()
    {
        ResponseType = ResponseType,
        ClientId = ClientId,
        RedirectUri = RedirectUri,
        Scope = Scope,
        State = State,
        CodeChallenge = CodeChallenge,
        CodeChallengeMethod = CodeChallengeMethod
    };
}

/// <summary>
/// RFC 6749-compliant OAuth 2.0 error response payload.
/// </summary>
public sealed class OAuthErrorResponse
{
    [JsonPropertyName("error")]
    public required string Error { get; set; }

    [JsonPropertyName("error_description")]
    public string? ErrorDescription { get; set; }
}

/// <summary>
/// Metadata returned by GET /oauth/authorize when the request is valid and user authentication is required.
/// </summary>
public sealed class OAuthAuthorizePromptResponse
{
    [JsonPropertyName("authorization_required")]
    public bool AuthorizationRequired { get; set; } = true;

    [JsonPropertyName("client_id")]
    public required string ClientId { get; set; }

    [JsonPropertyName("client_name")]
    public required string ClientName { get; set; }

    [JsonPropertyName("redirect_uri")]
    public required string RedirectUri { get; set; }

    [JsonPropertyName("scopes")]
    public required IReadOnlyList<string> Scopes { get; set; }

    [JsonPropertyName("state")]
    public string? State { get; set; }

    [JsonPropertyName("code_challenge")]
    public required string CodeChallenge { get; set; }

    [JsonPropertyName("code_challenge_method")]
    public required string CodeChallengeMethod { get; set; }
}

/// <summary>
/// RFC 6749-compliant OAuth 2.0 Token Response payload (POST /oauth/token).
/// </summary>
public sealed class OAuthTokenResponse
{
    [JsonPropertyName("access_token")]
    public required string AccessToken { get; init; }

    [JsonPropertyName("token_type")]
    public string TokenType { get; init; } = "Bearer";

    [JsonPropertyName("expires_in")]
    public required int ExpiresIn { get; init; }

    [JsonPropertyName("refresh_token")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RefreshToken { get; init; }

    [JsonPropertyName("scope")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Scope { get; init; }

    [JsonPropertyName("id_token")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? IdToken { get; init; }
}

/// <summary>
/// Normalized form-urlencoded request payload for POST /oauth/token.
/// </summary>
public sealed class OAuthTokenRequest
{
    public string? GrantType { get; init; }
    public string? Code { get; init; }
    public string? RedirectUri { get; init; }
    public string? CodeVerifier { get; init; }
    public string? RefreshToken { get; init; }
    public string? Scope { get; init; }
    public string? ClientId { get; init; }
    public string? ClientSecret { get; init; }
    public string? AuthorizationHeader { get; init; }
}

/// <summary>
/// Normalized form-urlencoded request payload for POST /oauth/revoke (RFC 7009).
/// </summary>
public sealed class OAuthRevokeRequest
{
    public string? Token { get; init; }
    public string? TokenTypeHint { get; init; }
    public string? ClientId { get; init; }
    public string? ClientSecret { get; init; }
    public string? AuthorizationHeader { get; init; }
}
