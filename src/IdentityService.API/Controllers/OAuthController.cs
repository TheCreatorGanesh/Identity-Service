using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Json;
using Asp.Versioning;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using IdentityService.Application.Interfaces;
using IdentityService.Core.DTOs;

namespace IdentityService.API.Controllers;

/// <summary>
/// OAuth 2.0 Authorization Server endpoints (RFC 6749 + RFC 7636 PKCE).
/// </summary>
[ApiController]
[ApiVersionNeutral]
[Route("oauth")]
[Produces("application/json")]
public sealed class OAuthController(
    IOAuthAuthorizationService authorizationService
) : ControllerBase
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    /// <summary>
    /// OAuth 2.0 Authorization Endpoint (GET /oauth/authorize).
    /// Validates client, redirect_uri, response_type, scope, and S256 PKCE parameters.
    /// </summary>
    /// <response code="200">Request is valid and user authentication is required.</response>
    /// <response code="302">Redirects to redirect_uri with authorization code or RFC 6749 error and state.</response>
    /// <response code="400">Missing, unknown, or mismatched client_id or redirect_uri (no redirect).</response>
    [AllowAnonymous]
    [HttpGet("authorize")]
    [ProducesResponseType(typeof(OAuthAuthorizePromptResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status302Found)]
    [ProducesResponseType(typeof(OAuthErrorResponse), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> AuthorizeGet(
        [FromQuery(Name = "response_type")] string? responseType,
        [FromQuery(Name = "client_id")] string? clientId,
        [FromQuery(Name = "redirect_uri")] string? redirectUri,
        [FromQuery(Name = "scope")] string? scope,
        [FromQuery(Name = "state")] string? state,
        [FromQuery(Name = "code_challenge")] string? codeChallenge,
        [FromQuery(Name = "code_challenge_method")] string? codeChallengeMethod,
        CancellationToken cancellationToken)
    {
        var request = new OAuthAuthorizeRequest
        {
            ResponseType = responseType,
            ClientId = clientId,
            RedirectUri = redirectUri,
            Scope = scope,
            State = state,
            CodeChallenge = codeChallenge,
            CodeChallengeMethod = codeChallengeMethod
        };

        string? authenticatedEmail = null;
        if (User.Identity?.IsAuthenticated == true)
        {
            authenticatedEmail = User.FindFirstValue(ClaimTypes.Email)
                              ?? User.FindFirstValue("email")
                              ?? User.Identity?.Name;
        }

        var result = await authorizationService.AuthorizeAsync(request, authenticatedEmail, cancellationToken);
        return MapResult(result);
    }

    /// <summary>
    /// OAuth 2.0 Authorization Endpoint (POST /oauth/authorize).
    /// Accepts either application/x-www-form-urlencoded or application/json with user credentials,
    /// authenticates via IExternalIdentityProvider, and issues a single-use authorization code.
    /// </summary>
    /// <response code="302">Redirects to redirect_uri with authorization code or RFC 6749 error and state.</response>
    /// <response code="400">Missing, unknown, or mismatched client_id or redirect_uri (no redirect).</response>
    /// <response code="401">Invalid user credentials.</response>
    /// <response code="503">Identity provider is unavailable.</response>
    [AllowAnonymous]
    [HttpPost("authorize")]
    [ProducesResponseType(StatusCodes.Status302Found)]
    [ProducesResponseType(typeof(OAuthErrorResponse), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(typeof(OAuthErrorResponse), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> AuthorizePost(CancellationToken cancellationToken)
    {
        var submitRequest = await ReadSubmitRequestAsync(cancellationToken);
        if (submitRequest is null)
        {
            return BadRequest(new OAuthErrorResponse
            {
                Error = "invalid_request",
                ErrorDescription = "Malformed authorization request body."
            });
        }

        var result = await authorizationService.AuthorizeWithCredentialsAsync(submitRequest, cancellationToken);
        return MapResult(result);
    }

    /// <summary>
    /// Explicit resource owner denial endpoint (POST /oauth/authorize/deny).
    /// Validates client and redirect_uri and redirects with RFC 6749 <c>access_denied</c>.
    /// </summary>
    [AllowAnonymous]
    [HttpPost("authorize/deny")]
    [ProducesResponseType(StatusCodes.Status302Found)]
    [ProducesResponseType(typeof(OAuthErrorResponse), StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> AuthorizeDeny(CancellationToken cancellationToken)
    {
        var submitRequest = await ReadSubmitRequestAsync(cancellationToken);
        if (submitRequest is null)
        {
            return BadRequest(new OAuthErrorResponse
            {
                Error = "invalid_request",
                ErrorDescription = "Malformed authorization request body."
            });
        }

        var result = await authorizationService.DenyAuthorizationAsync(submitRequest.ToAuthorizeRequest(), cancellationToken);
        return MapResult(result);
    }

    /// <summary>
    /// OpenID Connect UserInfo Endpoint (GET /oauth/userinfo).
    /// Returns claims for the authenticated Bearer token.
    /// </summary>
    /// <response code="200">Authenticated user claims.</response>
    /// <response code="401">Missing, invalid, or expired Bearer token.</response>
    [Authorize]
    [HttpGet("userinfo")]
    [ProducesResponseType(typeof(OAuthUserInfoResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ErrorResponse), StatusCodes.Status401Unauthorized)]
    public IActionResult UserInfo()
    {
        var sub = User.FindFirstValue(JwtRegisteredClaimNames.Sub)
               ?? User.FindFirstValue(ClaimTypes.NameIdentifier);

        if (string.IsNullOrWhiteSpace(sub))
        {
            return Unauthorized(new ErrorResponse
            {
                Error = "invalid_token",
                Detail = "Authenticated subject claim could not be resolved from Bearer token.",
                TraceId = HttpContext.TraceIdentifier
            });
        }

        var email = User.FindFirstValue("email") ?? User.FindFirstValue(ClaimTypes.Email);
        var name = User.FindFirstValue("name");
        var preferredUsername = User.FindFirstValue("preferred_username")
                             ?? User.FindFirstValue(ClaimTypes.Name)
                             ?? User.Identity?.Name;

        return Ok(new OAuthUserInfoResponse
        {
            Sub = sub,
            Email = email,
            Name = name,
            PreferredUsername = preferredUsername
        });
    }

    private async Task<OAuthAuthorizeSubmitRequest?> ReadSubmitRequestAsync(CancellationToken cancellationToken)
    {
        if (Request.HasFormContentType)
        {
            var form = await Request.ReadFormAsync(cancellationToken);

            return new OAuthAuthorizeSubmitRequest
            {
                ResponseType = form["response_type"],
                ClientId = form["client_id"],
                RedirectUri = form["redirect_uri"],
                Scope = form["scope"],
                State = form["state"],
                CodeChallenge = form["code_challenge"],
                CodeChallengeMethod = form["code_challenge_method"],
                Email = form["email"],
                Password = form["password"]
            };
        }

        try
        {
            return await JsonSerializer.DeserializeAsync<OAuthAuthorizeSubmitRequest>(
                Request.Body,
                JsonOptions,
                cancellationToken);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private IActionResult MapResult(OAuthAuthorizeResult result) =>
        result.Outcome switch
        {
            OAuthAuthorizeOutcome.InvalidClientOrRedirectUri => BadRequest(new OAuthErrorResponse
            {
                Error = result.Error ?? "invalid_request",
                ErrorDescription = result.ErrorDescription
            }),
            OAuthAuthorizeOutcome.RedirectError or OAuthAuthorizeOutcome.RedirectSuccess =>
                Redirect(result.RedirectUrl!),
            OAuthAuthorizeOutcome.LoginRequired => Ok(result.Prompt!),
            OAuthAuthorizeOutcome.AuthenticationFailed => Unauthorized(new ErrorResponse
            {
                Error = result.Error ?? "InvalidCredentials",
                Detail = result.ErrorDescription ?? "Authentication failed.",
                TraceId = HttpContext.TraceIdentifier
            }),
            OAuthAuthorizeOutcome.ProviderUnavailable => StatusCode(StatusCodes.Status503ServiceUnavailable, new OAuthErrorResponse
            {
                Error = result.Error ?? "server_error",
                ErrorDescription = result.ErrorDescription
            }),
            _ => StatusCode(StatusCodes.Status500InternalServerError, new OAuthErrorResponse
            {
                Error = "server_error",
                ErrorDescription = "Unexpected authorization outcome."
            })
        };
}
