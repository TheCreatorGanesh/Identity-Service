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

    /// <summary>
    /// Whether the resource owner approves the authorization request (defaults to true).
    /// Set to false to explicitly deny and trigger an <c>access_denied</c> redirect.
    /// </summary>
    [JsonPropertyName("approve")]
    public bool Approve { get; set; } = true;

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
