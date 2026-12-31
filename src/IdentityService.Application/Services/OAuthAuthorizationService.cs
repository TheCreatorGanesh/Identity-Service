using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using IdentityService.Application.Interfaces;
using IdentityService.Core.DTOs;
using IdentityService.Core.Enums;
using IdentityService.Core.Interfaces;
using IdentityService.Core.Models;

namespace IdentityService.Application.Services;

/// <summary>
/// Orchestrates OAuth 2.0 Authorization Code + PKCE (RFC 6749 + RFC 7636) requests,
/// delegating user authentication to <see cref="IExternalIdentityProvider"/> and persisting
/// single-use authorization codes via <see cref="IOAuthAuthorizationCodeRepository"/>.
/// </summary>
public sealed class OAuthAuthorizationService : IOAuthAuthorizationService
{
    private static readonly TimeSpan AuthorizationCodeLifetime = TimeSpan.FromMinutes(5);

    private readonly IOAuthClientRepository _clientRepository;
    private readonly IOAuthAuthorizationCodeRepository _authorizationCodeRepository;
    private readonly IExternalIdentityProvider _externalIdp;
    private readonly IIdentityUserRepository _userRepository;
    private readonly ILogger<OAuthAuthorizationService> _logger;

    public OAuthAuthorizationService(
        IOAuthClientRepository clientRepository,
        IOAuthAuthorizationCodeRepository authorizationCodeRepository,
        IExternalIdentityProvider externalIdp,
        IIdentityUserRepository userRepository,
        ILogger<OAuthAuthorizationService> logger)
    {
        _clientRepository = clientRepository;
        _authorizationCodeRepository = authorizationCodeRepository;
        _externalIdp = externalIdp;
        _userRepository = userRepository;
        _logger = logger;
    }

    public async Task<OAuthAuthorizeResult> AuthorizeAsync(
        OAuthAuthorizeRequest request,
        string? authenticatedUserEmail,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var (validationError, client, registeredRedirectUri, requestedScopes) =
            await ValidateAuthorizeRequestAsync(request, cancellationToken);

        if (validationError is not null)
        {
            return validationError;
        }

        if (string.IsNullOrWhiteSpace(authenticatedUserEmail))
        {
            return new OAuthAuthorizeResult(
                Outcome: OAuthAuthorizeOutcome.LoginRequired,
                Prompt: new OAuthAuthorizePromptResponse
                {
                    ClientId = client!.ClientId,
                    ClientName = client.ClientName,
                    RedirectUri = registeredRedirectUri!,
                    Scopes = requestedScopes!,
                    State = request.State,
                    CodeChallenge = request.CodeChallenge!,
                    CodeChallengeMethod = request.CodeChallengeMethod!
                });
        }

        var user = await _userRepository.GetByNormalizedEmailAsync(
            authenticatedUserEmail.Trim().ToLowerInvariant(),
            cancellationToken);

        if (user is null)
        {
            _logger.LogWarning("Authenticated user does not exist in Identity DB for client {ClientId}.", client!.ClientId);
            return RedirectError(registeredRedirectUri!, "access_denied", "User account is not registered in the system.", request.State);
        }

        return await IssueAuthorizationCodeAsync(
            client!.ClientId,
            user.AggregateId,
            registeredRedirectUri!,
            requestedScopes!,
            request.CodeChallenge!,
            request.CodeChallengeMethod!,
            request.State,
            cancellationToken);
    }

    public async Task<OAuthAuthorizeResult> AuthorizeWithCredentialsAsync(
        OAuthAuthorizeSubmitRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var (validationError, client, registeredRedirectUri, requestedScopes) =
            await ValidateAuthorizeRequestAsync(request.ToAuthorizeRequest(), cancellationToken);

        if (validationError is not null)
        {
            return validationError;
        }

        if (string.IsNullOrWhiteSpace(request.Email) || string.IsNullOrWhiteSpace(request.Password))
        {
            return new OAuthAuthorizeResult(
                Outcome: OAuthAuthorizeOutcome.AuthenticationFailed,
                Error: AuthFailureReason.InvalidCredentials.ToString(),
                ErrorDescription: "Email and password are required.");
        }

        var authResult = await _externalIdp.AuthenticateAsync(request.Email, request.Password, cancellationToken);
        if (!authResult.IsSuccess)
        {
            _logger.LogWarning("OAuth authorize authentication failed for client {ClientId}.", client!.ClientId);

            return authResult.FailureReason switch
            {
                AuthFailureReason.UserDisabled => RedirectError(
                    registeredRedirectUri!,
                    "access_denied",
                    authResult.ErrorMessage ?? "User account is disabled.",
                    request.State),
                AuthFailureReason.ProviderUnavailable => new OAuthAuthorizeResult(
                    Outcome: OAuthAuthorizeOutcome.ProviderUnavailable,
                    Error: "server_error",
                    ErrorDescription: authResult.ErrorMessage ?? "Identity provider is temporarily unavailable."),
                _ => new OAuthAuthorizeResult(
                    Outcome: OAuthAuthorizeOutcome.AuthenticationFailed,
                    Error: authResult.FailureReason.ToString(),
                    ErrorDescription: authResult.ErrorMessage ?? "Invalid email or password.")
            };
        }

        var normalizedEmail = (authResult.Email ?? request.Email).Trim().ToLowerInvariant();
        var user = await _userRepository.GetByNormalizedEmailAsync(normalizedEmail, cancellationToken);
        if (user is null)
        {
            _logger.LogWarning("User authenticated via IdP but does not exist in Identity DB for client {ClientId}.", client!.ClientId);
            return RedirectError(registeredRedirectUri!, "access_denied", "User account is not registered in the system.", request.State);
        }

        return await IssueAuthorizationCodeAsync(
            client!.ClientId,
            user.AggregateId,
            registeredRedirectUri!,
            requestedScopes!,
            request.CodeChallenge!,
            request.CodeChallengeMethod!,
            request.State,
            cancellationToken);
    }

    public async Task<OAuthAuthorizeResult> DenyAuthorizationAsync(
        OAuthAuthorizeRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var (validationError, client, registeredRedirectUri, _) =
            await ValidateAuthorizeRequestAsync(request, cancellationToken);

        if (validationError is not null)
        {
            return validationError;
        }

        _logger.LogInformation("Resource owner denied authorization for client {ClientId}.", client!.ClientId);
        return RedirectError(registeredRedirectUri!, "access_denied", "The resource owner denied the request.", request.State);
    }

    private async Task<(OAuthAuthorizeResult? ErrorResult, OAuthClientRecord? Client, string? RedirectUri, IReadOnlyList<string>? Scopes)>
        ValidateAuthorizeRequestAsync(OAuthAuthorizeRequest request, CancellationToken cancellationToken)
    {
        // Step 1: Validate client_id and redirect_uri first (RFC 6749 Section 4.1.2.1: NEVER redirect if invalid).
        if (string.IsNullOrWhiteSpace(request.ClientId))
        {
            return (DirectError("invalid_request", "Missing required parameter: client_id."), null, null, null);
        }

        var client = await _clientRepository.GetByClientIdAsync(request.ClientId.Trim(), cancellationToken);
        if (client is null || !client.IsActive)
        {
            _logger.LogWarning("Authorization request rejected for unknown or inactive client_id.");
            return (DirectError("unauthorized_client", "Unknown or inactive client_id."), null, null, null);
        }

        if (string.IsNullOrWhiteSpace(request.RedirectUri))
        {
            return (DirectError("invalid_request", "Missing required parameter: redirect_uri."), null, null, null);
        }

        var requestedRedirectUri = request.RedirectUri.Trim();
        var registeredRedirectUri = client.RedirectUris.FirstOrDefault(
            uri => string.Equals(uri, requestedRedirectUri, StringComparison.Ordinal));

        if (registeredRedirectUri is null || !Uri.TryCreate(registeredRedirectUri, UriKind.Absolute, out _))
        {
            _logger.LogWarning("Authorization request rejected due to redirect_uri mismatch for client {ClientId}.", client.ClientId);
            return (DirectError("invalid_request", "The redirect_uri does not match any registered URI for this client."), null, null, null);
        }

        // Step 2: Client and redirect_uri are verified; all subsequent errors MUST redirect with state.
        if (!client.AllowedGrantTypes.Contains("authorization_code", StringComparer.Ordinal))
        {
            return (RedirectError(registeredRedirectUri, "unauthorized_client", "Client is not authorized for the authorization_code grant type.", request.State), null, null, null);
        }

        if (string.IsNullOrWhiteSpace(request.ResponseType))
        {
            return (RedirectError(registeredRedirectUri, "invalid_request", "Missing required parameter: response_type.", request.State), null, null, null);
        }

        if (!string.Equals(request.ResponseType, "code", StringComparison.Ordinal))
        {
            return (RedirectError(registeredRedirectUri, "unsupported_response_type", "Only response_type=code is supported.", request.State), null, null, null);
        }

        // Step 3: Validate mandatory PKCE (RFC 7636 S256).
        if (string.IsNullOrWhiteSpace(request.CodeChallenge))
        {
            return (RedirectError(registeredRedirectUri, "invalid_request", "Missing required parameter: code_challenge.", request.State), null, null, null);
        }

        if (!IsValidCodeChallenge(request.CodeChallenge))
        {
            return (RedirectError(registeredRedirectUri, "invalid_request", "Invalid code_challenge format.", request.State), null, null, null);
        }

        if (!string.Equals(request.CodeChallengeMethod, "S256", StringComparison.Ordinal))
        {
            return (RedirectError(registeredRedirectUri, "invalid_request", "Unsupported or missing code_challenge_method. Only S256 is supported.", request.State), null, null, null);
        }

        // Step 4: Validate scopes against client.AllowedScopes.
        IReadOnlyList<string> scopes;
        if (string.IsNullOrWhiteSpace(request.Scope))
        {
            scopes = client.AllowedScopes;
        }
        else
        {
            var requested = request.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (var scope in requested)
            {
                if (!client.AllowedScopes.Contains(scope, StringComparer.Ordinal))
                {
                    return (RedirectError(registeredRedirectUri, "invalid_scope", $"Requested scope '{scope}' is not allowed for this client.", request.State), null, null, null);
                }
            }
            scopes = requested;
        }

        return (null, client, registeredRedirectUri, scopes);
    }

    private async Task<OAuthAuthorizeResult> IssueAuthorizationCodeAsync(
        string clientId,
        string userId,
        string registeredRedirectUri,
        IReadOnlyList<string> scopes,
        string codeChallenge,
        string codeChallengeMethod,
        string? state,
        CancellationToken cancellationToken)
    {
        var code = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var now = DateTimeOffset.UtcNow;

        var record = new OAuthAuthorizationCodeRecord(
            Code: code,
            ClientId: clientId,
            UserId: userId,
            RedirectUri: registeredRedirectUri,
            Scopes: scopes,
            CodeChallenge: codeChallenge,
            CodeChallengeMethod: codeChallengeMethod,
            ExpiresAt: now.Add(AuthorizationCodeLifetime),
            ConsumedAt: null,
            CreatedAt: now);

        await _authorizationCodeRepository.CreateAsync(record, cancellationToken);

        var parameters = new Dictionary<string, string?>
        {
            ["code"] = code
        };
        if (!string.IsNullOrEmpty(state))
        {
            parameters["state"] = state;
        }

        var redirectUrl = AppendQueryParameters(registeredRedirectUri, parameters);
        _logger.LogInformation("Issued authorization code for client {ClientId} and user {UserId}.", clientId, userId);

        return new OAuthAuthorizeResult(
            Outcome: OAuthAuthorizeOutcome.RedirectSuccess,
            RedirectUrl: redirectUrl,
            AuthorizationCode: code);
    }

    private static OAuthAuthorizeResult DirectError(string error, string description) =>
        new(
            Outcome: OAuthAuthorizeOutcome.InvalidClientOrRedirectUri,
            Error: error,
            ErrorDescription: description);

    private static OAuthAuthorizeResult RedirectError(string registeredRedirectUri, string error, string description, string? state)
    {
        var parameters = new Dictionary<string, string?>
        {
            ["error"] = error,
            ["error_description"] = description
        };
        if (!string.IsNullOrEmpty(state))
        {
            parameters["state"] = state;
        }

        return new OAuthAuthorizeResult(
            Outcome: OAuthAuthorizeOutcome.RedirectError,
            RedirectUrl: AppendQueryParameters(registeredRedirectUri, parameters),
            Error: error,
            ErrorDescription: description);
    }

    private static bool IsValidCodeChallenge(string codeChallenge)
    {
        // RFC 7636 Section 4.2: S256 produces 43 base64url chars; spec allows 43..128 unreserved chars [A-Za-z0-9-_]
        if (codeChallenge.Length is < 43 or > 128)
        {
            return false;
        }

        foreach (var c in codeChallenge)
        {
            var isValid = (c is >= 'A' and <= 'Z')
                       || (c is >= 'a' and <= 'z')
                       || (c is >= '0' and <= '9')
                       || c is '-' or '_';
            if (!isValid)
            {
                return false;
            }
        }

        return true;
    }

    private static string AppendQueryParameters(string baseUri, IReadOnlyDictionary<string, string?> parameters)
    {
        var fragmentIndex = baseUri.IndexOf('#');
        var uriWithoutFragment = fragmentIndex >= 0 ? baseUri[..fragmentIndex] : baseUri;
        var fragment = fragmentIndex >= 0 ? baseUri[fragmentIndex..] : string.Empty;

        var builder = new StringBuilder(uriWithoutFragment);
        var hasQuery = uriWithoutFragment.Contains('?');

        foreach (var (key, value) in parameters)
        {
            if (value is null)
            {
                continue;
            }

            builder.Append(hasQuery ? '&' : '?');
            builder.Append(Uri.EscapeDataString(key));
            builder.Append('=');
            builder.Append(Uri.EscapeDataString(value));
            hasQuery = true;
        }

        builder.Append(fragment);
        return builder.ToString();
    }
}
