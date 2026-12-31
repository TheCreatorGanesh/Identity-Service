using System.Text;
using Microsoft.Extensions.Logging;
using IdentityService.Application.Interfaces;
using IdentityService.Core.DTOs;
using IdentityService.Core.Interfaces;
using IdentityService.Core.Models;

namespace IdentityService.Application.Services;

/// <summary>
/// Implements OAuth 2.0 Token Issuance (RFC 6749 + RFC 7636 PKCE + refresh token rotation/reuse detection)
/// and Token Revocation (RFC 7009).
/// </summary>
public sealed class OAuthTokenService : IOAuthTokenService
{
    private static readonly TimeSpan RefreshTokenLifetime = TimeSpan.FromDays(30);

    private readonly IOAuthClientRepository _clientRepository;
    private readonly IOAuthAuthorizationCodeRepository _authorizationCodeRepository;
    private readonly IOAuthRefreshTokenRepository _refreshTokenRepository;
    private readonly IIdentityUserRepository _userRepository;
    private readonly IJwtTokenGenerator _jwtTokenGenerator;
    private readonly ILogger<OAuthTokenService> _logger;

    public OAuthTokenService(
        IOAuthClientRepository clientRepository,
        IOAuthAuthorizationCodeRepository authorizationCodeRepository,
        IOAuthRefreshTokenRepository refreshTokenRepository,
        IIdentityUserRepository userRepository,
        IJwtTokenGenerator jwtTokenGenerator,
        ILogger<OAuthTokenService> logger)
    {
        _clientRepository = clientRepository;
        _authorizationCodeRepository = authorizationCodeRepository;
        _refreshTokenRepository = refreshTokenRepository;
        _userRepository = userRepository;
        _jwtTokenGenerator = jwtTokenGenerator;
        _logger = logger;
    }

    public async Task<OAuthTokenResult> ExchangeTokenAsync(
        OAuthTokenRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var (authError, client, usedBasicAuth) = await AuthenticateClientAsync(
            request.AuthorizationHeader,
            request.ClientId,
            request.ClientSecret,
            requireClientId: true,
            cancellationToken);

        if (authError is not null)
        {
            return authError;
        }

        if (string.IsNullOrWhiteSpace(request.GrantType))
        {
            return TokenError(OAuthTokenOutcome.InvalidRequest, "invalid_request", "Missing required parameter: grant_type.", usedBasicAuth);
        }

        var grantType = request.GrantType.Trim();

        return grantType switch
        {
            "authorization_code" => await HandleAuthorizationCodeGrantAsync(request, client!, usedBasicAuth, cancellationToken),
            "refresh_token" => await HandleRefreshTokenGrantAsync(request, client!, usedBasicAuth, cancellationToken),
            "client_credentials" => HandleClientCredentialsGrant(request, client!, usedBasicAuth),
            _ => TokenError(OAuthTokenOutcome.UnsupportedGrantType, "unsupported_grant_type", $"Unsupported grant_type '{grantType}'.", usedBasicAuth)
        };
    }

    public async Task<OAuthRevokeResult> RevokeTokenAsync(
        OAuthRevokeRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var hasClientCredentials = !string.IsNullOrWhiteSpace(request.AuthorizationHeader)
                                || !string.IsNullOrWhiteSpace(request.ClientId)
                                || !string.IsNullOrWhiteSpace(request.ClientSecret);

        OAuthClientRecord? authenticatedClient = null;
        var usedBasicAuth = false;

        if (hasClientCredentials)
        {
            var (authError, client, basicUsed) = await AuthenticateClientAsync(
                request.AuthorizationHeader,
                request.ClientId,
                request.ClientSecret,
                requireClientId: true,
                cancellationToken);

            if (authError is not null)
            {
                return new OAuthRevokeResult(authError.Outcome, authError.Error, authError.ErrorDescription, authError.UsedBasicAuth);
            }

            authenticatedClient = client;
            usedBasicAuth = basicUsed;
        }

        if (string.IsNullOrWhiteSpace(request.Token))
        {
            return new OAuthRevokeResult(OAuthTokenOutcome.InvalidRequest, "invalid_request", "Missing required parameter: token.", usedBasicAuth);
        }

        var tokenHash = OAuthCryptoHelper.HashSecretOrToken(request.Token.Trim());
        var existingToken = await _refreshTokenRepository.GetByTokenHashAsync(tokenHash, cancellationToken);

        if (existingToken is null)
        {
            // Per RFC 7009 Section 2.2: unknown, expired, or stateless access tokens return 200 OK.
            return new OAuthRevokeResult(OAuthTokenOutcome.Success, UsedBasicAuth: usedBasicAuth);
        }

        if (authenticatedClient is not null &&
            !string.Equals(existingToken.ClientId, authenticatedClient.ClientId, StringComparison.Ordinal))
        {
            // Per RFC 7009 Section 2.2: do not revoke another client's token, still return 200 OK.
            _logger.LogWarning("Client {ClientId} attempted to revoke token belonging to another client.", authenticatedClient.ClientId);
            return new OAuthRevokeResult(OAuthTokenOutcome.Success, UsedBasicAuth: usedBasicAuth);
        }

        if (authenticatedClient is null)
        {
            var tokenClient = await _clientRepository.GetByClientIdAsync(existingToken.ClientId, cancellationToken);
            if (tokenClient is { IsConfidential: true })
            {
                return new OAuthRevokeResult(OAuthTokenOutcome.InvalidClient, "invalid_client", "Client authentication is required to revoke tokens for confidential clients.", usedBasicAuth);
            }
        }

        await _refreshTokenRepository.RevokeAsync(existingToken.Id, DateTimeOffset.UtcNow, cancellationToken);

        // Invalidate the entire refresh token chain if this token was part of a rotated chain.
        if (existingToken.ReplacedByTokenId is not null)
        {
            await _refreshTokenRepository.RevokeAllForUserAsync(existingToken.UserId, existingToken.ClientId, cancellationToken);
        }

        _logger.LogInformation("Revoked refresh token {TokenId} for client {ClientId}.", existingToken.Id, existingToken.ClientId);
        return new OAuthRevokeResult(OAuthTokenOutcome.Success, UsedBasicAuth: usedBasicAuth);
    }

    private async Task<OAuthTokenResult> HandleAuthorizationCodeGrantAsync(
        OAuthTokenRequest request,
        OAuthClientRecord client,
        bool usedBasicAuth,
        CancellationToken cancellationToken)
    {
        if (!client.AllowedGrantTypes.Contains("authorization_code", StringComparer.Ordinal))
        {
            return TokenError(OAuthTokenOutcome.UnauthorizedClient, "unauthorized_client", "Client is not authorized for the authorization_code grant type.", usedBasicAuth);
        }

        if (string.IsNullOrWhiteSpace(request.Code))
        {
            return TokenError(OAuthTokenOutcome.InvalidRequest, "invalid_request", "Missing required parameter: code.", usedBasicAuth);
        }

        if (string.IsNullOrWhiteSpace(request.RedirectUri))
        {
            return TokenError(OAuthTokenOutcome.InvalidRequest, "invalid_request", "Missing required parameter: redirect_uri.", usedBasicAuth);
        }

        if (string.IsNullOrWhiteSpace(request.CodeVerifier))
        {
            return TokenError(OAuthTokenOutcome.InvalidRequest, "invalid_request", "Missing required parameter: code_verifier.", usedBasicAuth);
        }

        var codeRecord = await _authorizationCodeRepository.ConsumeAsync(request.Code.Trim(), cancellationToken);
        if (codeRecord is null)
        {
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "Authorization code is invalid, expired, or already used.", usedBasicAuth);
        }

        if (!string.Equals(codeRecord.ClientId, client.ClientId, StringComparison.Ordinal))
        {
            _logger.LogWarning("Authorization code client mismatch for client {ClientId}.", client.ClientId);
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "Authorization code was not issued to this client.", usedBasicAuth);
        }

        if (!string.Equals(codeRecord.RedirectUri, request.RedirectUri.Trim(), StringComparison.Ordinal))
        {
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "redirect_uri does not match the authorization request.", usedBasicAuth);
        }

        if (!string.Equals(codeRecord.CodeChallengeMethod, "S256", StringComparison.Ordinal) ||
            !OAuthCryptoHelper.VerifyPkceS256(request.CodeVerifier.Trim(), codeRecord.CodeChallenge))
        {
            _logger.LogWarning("PKCE verification failed for client {ClientId}.", client.ClientId);
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "PKCE code_verifier verification failed.", usedBasicAuth);
        }

        var user = await _userRepository.GetByAggregateIdAsync(codeRecord.UserId, cancellationToken);
        if (user is null)
        {
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "User associated with the authorization code no longer exists.", usedBasicAuth);
        }

        string? rawRefreshToken = null;
        if (client.AllowedGrantTypes.Contains("refresh_token", StringComparer.Ordinal))
        {
            rawRefreshToken = OAuthCryptoHelper.GenerateOpaqueToken();
            var now = DateTimeOffset.UtcNow;
            var refreshRecord = new OAuthRefreshTokenRecord(
                Id: Guid.NewGuid(),
                TokenHash: OAuthCryptoHelper.HashSecretOrToken(rawRefreshToken),
                ClientId: client.ClientId,
                UserId: user.AggregateId,
                Scopes: codeRecord.Scopes,
                ExpiresAt: now.Add(RefreshTokenLifetime),
                CreatedAt: now);

            await _refreshTokenRepository.CreateAsync(refreshRecord, cancellationToken);
        }

        var response = BuildUserTokenResponse(user, client.ClientId, codeRecord.Scopes, rawRefreshToken);
        return new OAuthTokenResult(OAuthTokenOutcome.Success, TokenResponse: response, UsedBasicAuth: usedBasicAuth);
    }

    private async Task<OAuthTokenResult> HandleRefreshTokenGrantAsync(
        OAuthTokenRequest request,
        OAuthClientRecord client,
        bool usedBasicAuth,
        CancellationToken cancellationToken)
    {
        if (!client.AllowedGrantTypes.Contains("refresh_token", StringComparer.Ordinal))
        {
            return TokenError(OAuthTokenOutcome.UnauthorizedClient, "unauthorized_client", "Client is not authorized for the refresh_token grant type.", usedBasicAuth);
        }

        if (string.IsNullOrWhiteSpace(request.RefreshToken))
        {
            return TokenError(OAuthTokenOutcome.InvalidRequest, "invalid_request", "Missing required parameter: refresh_token.", usedBasicAuth);
        }

        var tokenHash = OAuthCryptoHelper.HashSecretOrToken(request.RefreshToken.Trim());
        var existingToken = await _refreshTokenRepository.GetByTokenHashAsync(tokenHash, cancellationToken);

        if (existingToken is null)
        {
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "Invalid refresh token.", usedBasicAuth);
        }

        if (!string.Equals(existingToken.ClientId, client.ClientId, StringComparison.Ordinal))
        {
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "Refresh token was not issued to this client.", usedBasicAuth);
        }

        if (existingToken.RevokedAt is not null)
        {
            _logger.LogWarning(
                "Refresh token reuse detected for user {UserId} and client {ClientId} (token {TokenId}). Revoking active token chain.",
                existingToken.UserId,
                existingToken.ClientId,
                existingToken.Id);

            await _refreshTokenRepository.RevokeAllForUserAsync(existingToken.UserId, existingToken.ClientId, cancellationToken);
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "Refresh token has been revoked.", usedBasicAuth);
        }

        if (existingToken.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "Refresh token has expired.", usedBasicAuth);
        }

        IReadOnlyList<string> effectiveScopes = existingToken.Scopes;
        if (!string.IsNullOrWhiteSpace(request.Scope))
        {
            var requestedScopes = request.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (var scope in requestedScopes)
            {
                if (!existingToken.Scopes.Contains(scope, StringComparer.Ordinal))
                {
                    return TokenError(OAuthTokenOutcome.InvalidScope, "invalid_scope", $"Requested scope '{scope}' exceeds the originally granted scopes.", usedBasicAuth);
                }
            }
            effectiveScopes = requestedScopes;
        }

        var user = await _userRepository.GetByAggregateIdAsync(existingToken.UserId, cancellationToken);
        if (user is null)
        {
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "User associated with the refresh token no longer exists.", usedBasicAuth);
        }

        var newRawRefreshToken = OAuthCryptoHelper.GenerateOpaqueToken();
        var now = DateTimeOffset.UtcNow;
        var replacementRecord = new OAuthRefreshTokenRecord(
            Id: Guid.NewGuid(),
            TokenHash: OAuthCryptoHelper.HashSecretOrToken(newRawRefreshToken),
            ClientId: client.ClientId,
            UserId: user.AggregateId,
            Scopes: effectiveScopes,
            ExpiresAt: now.Add(RefreshTokenLifetime),
            CreatedAt: now);

        var rotated = await _refreshTokenRepository.RotateAsync(existingToken.Id, replacementRecord, cancellationToken);
        if (rotated is null)
        {
            await _refreshTokenRepository.RevokeAllForUserAsync(existingToken.UserId, existingToken.ClientId, cancellationToken);
            return TokenError(OAuthTokenOutcome.InvalidGrant, "invalid_grant", "Refresh token could not be rotated.", usedBasicAuth);
        }

        var response = BuildUserTokenResponse(user, client.ClientId, effectiveScopes, newRawRefreshToken);
        return new OAuthTokenResult(OAuthTokenOutcome.Success, TokenResponse: response, UsedBasicAuth: usedBasicAuth);
    }

    private OAuthTokenResult HandleClientCredentialsGrant(
        OAuthTokenRequest request,
        OAuthClientRecord client,
        bool usedBasicAuth)
    {
        if (!client.IsConfidential)
        {
            return TokenError(OAuthTokenOutcome.UnauthorizedClient, "unauthorized_client", "Public clients cannot use the client_credentials grant type.", usedBasicAuth);
        }

        if (!client.AllowedGrantTypes.Contains("client_credentials", StringComparer.Ordinal))
        {
            return TokenError(OAuthTokenOutcome.UnauthorizedClient, "unauthorized_client", "Client is not authorized for the client_credentials grant type.", usedBasicAuth);
        }

        IReadOnlyList<string> effectiveScopes = client.AllowedScopes;
        if (!string.IsNullOrWhiteSpace(request.Scope))
        {
            var requestedScopes = request.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (var scope in requestedScopes)
            {
                if (!client.AllowedScopes.Contains(scope, StringComparer.Ordinal))
                {
                    return TokenError(OAuthTokenOutcome.InvalidScope, "invalid_scope", $"Requested scope '{scope}' is not allowed for this client.", usedBasicAuth);
                }
            }
            effectiveScopes = requestedScopes;
        }

        var (accessToken, expiresIn) = _jwtTokenGenerator.GenerateClientCredentialsToken(client, effectiveScopes);
        var response = new OAuthTokenResponse
        {
            AccessToken = accessToken,
            TokenType = "Bearer",
            ExpiresIn = expiresIn,
            Scope = effectiveScopes.Count > 0 ? string.Join(' ', effectiveScopes) : null
        };

        return new OAuthTokenResult(OAuthTokenOutcome.Success, TokenResponse: response, UsedBasicAuth: usedBasicAuth);
    }

    private OAuthTokenResponse BuildUserTokenResponse(
        IdentityUserRecord user,
        string clientId,
        IReadOnlyList<string> scopes,
        string? refreshToken)
    {
        var (accessToken, expiresIn) = _jwtTokenGenerator.GenerateOAuthAccessToken(user, clientId, scopes);
        string? idToken = scopes.Contains("openid", StringComparer.Ordinal)
            ? _jwtTokenGenerator.GenerateIdToken(user, clientId, scopes)
            : null;

        return new OAuthTokenResponse
        {
            AccessToken = accessToken,
            TokenType = "Bearer",
            ExpiresIn = expiresIn,
            RefreshToken = refreshToken,
            Scope = scopes.Count > 0 ? string.Join(' ', scopes) : null,
            IdToken = idToken
        };
    }

    private async Task<(OAuthTokenResult? Error, OAuthClientRecord? Client, bool UsedBasicAuth)> AuthenticateClientAsync(
        string? authorizationHeader,
        string? formClientId,
        string? formClientSecret,
        bool requireClientId,
        CancellationToken cancellationToken)
    {
        string? clientId = null;
        string? clientSecret = null;
        var usedBasicAuth = false;

        if (!string.IsNullOrWhiteSpace(authorizationHeader))
        {
            if (!TryParseBasicAuth(authorizationHeader, out var basicClientId, out var basicClientSecret))
            {
                return (TokenError(OAuthTokenOutcome.InvalidClient, "invalid_client", "Malformed HTTP Basic authorization header.", usedBasicAuth: true), null, true);
            }

            if (!string.IsNullOrWhiteSpace(formClientId) || !string.IsNullOrWhiteSpace(formClientSecret))
            {
                return (TokenError(OAuthTokenOutcome.InvalidRequest, "invalid_request", "Client must not use multiple authentication methods in a single request.", usedBasicAuth: true), null, true);
            }

            clientId = basicClientId;
            clientSecret = basicClientSecret;
            usedBasicAuth = true;
        }
        else
        {
            clientId = string.IsNullOrWhiteSpace(formClientId) ? null : formClientId.Trim();
            clientSecret = string.IsNullOrEmpty(formClientSecret) ? null : formClientSecret;
        }

        if (string.IsNullOrWhiteSpace(clientId))
        {
            if (!requireClientId)
            {
                return (null, null, usedBasicAuth);
            }

            var outcome = usedBasicAuth ? OAuthTokenOutcome.InvalidClient : OAuthTokenOutcome.InvalidRequest;
            var error = usedBasicAuth ? "invalid_client" : "invalid_request";
            return (TokenError(outcome, error, "Missing required parameter: client_id.", usedBasicAuth), null, usedBasicAuth);
        }

        var client = await _clientRepository.GetByClientIdAsync(clientId, cancellationToken);
        if (client is null || !client.IsActive)
        {
            _logger.LogWarning("Token request rejected for unknown or inactive client.");
            return (TokenError(OAuthTokenOutcome.InvalidClient, "invalid_client", "Unknown or inactive client.", usedBasicAuth), null, usedBasicAuth);
        }

        if (client.IsConfidential)
        {
            if (string.IsNullOrEmpty(clientSecret) ||
                string.IsNullOrEmpty(client.ClientSecretHash) ||
                !OAuthCryptoHelper.VerifyHash(clientSecret, client.ClientSecretHash))
            {
                _logger.LogWarning("Invalid client_secret for confidential client {ClientId}.", client.ClientId);
                return (TokenError(OAuthTokenOutcome.InvalidClient, "invalid_client", "Invalid client credentials.", usedBasicAuth), null, usedBasicAuth);
            }
        }

        return (null, client, usedBasicAuth);
    }

    private static bool TryParseBasicAuth(string header, out string clientId, out string clientSecret)
    {
        clientId = string.Empty;
        clientSecret = string.Empty;

        var trimmed = header.Trim();
        if (!trimmed.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var encoded = trimmed[6..].Trim();
        if (string.IsNullOrEmpty(encoded))
        {
            return false;
        }

        byte[] decodedBytes;
        try
        {
            decodedBytes = Convert.FromBase64String(encoded);
        }
        catch (FormatException)
        {
            return false;
        }

        var decoded = Encoding.UTF8.GetString(decodedBytes);
        var separatorIndex = decoded.IndexOf(':');
        if (separatorIndex <= 0)
        {
            return false;
        }

        try
        {
            clientId = Uri.UnescapeDataString(decoded[..separatorIndex]);
            clientSecret = Uri.UnescapeDataString(decoded[(separatorIndex + 1)..]);
        }
        catch (UriFormatException)
        {
            return false;
        }

        return !string.IsNullOrWhiteSpace(clientId);
    }

    private static OAuthTokenResult TokenError(
        OAuthTokenOutcome outcome,
        string error,
        string description,
        bool usedBasicAuth) =>
        new(outcome, Error: error, ErrorDescription: description, UsedBasicAuth: usedBasicAuth);
}
