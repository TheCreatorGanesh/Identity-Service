using Microsoft.AspNetCore.Authorization;
using Microsoft.OpenApi;
using IdentityService.Core.Configuration;

namespace IdentityService.API.OpenApi;

/// <summary>
/// Configures OpenAPI 3.x document and operation transformers for OAuth 2.0 / OIDC and Bearer auth.
/// </summary>
public static class OpenApiConfigurationExtensions
{
    public const string BearerSchemeId = "BearerAuth";
    public const string OAuth2SchemeId = "OAuth2";

    public static IServiceCollection AddIdentityServiceOpenApi(
        this IServiceCollection services,
        JwtOptions jwtOptions)
    {
        services.AddOpenApi(options =>
        {
            options.AddDocumentTransformer((document, context, ct) =>
            {
                ApplyDocumentMetadata(document, jwtOptions);
                return Task.CompletedTask;
            });

            options.AddOperationTransformer((operation, context, ct) =>
            {
                var metadata = context.Description.ActionDescriptor.EndpointMetadata;
                var hasAuthorize = metadata.Any(m => m is AuthorizeAttribute);
                var hasAllowAnonymous = metadata.Any(m => m is AllowAnonymousAttribute);
                var httpMethod = context.Description.HttpMethod;
                var relativePath = context.Description.RelativePath;

                ApplyOperationMetadata(
                    operation,
                    context.Document,
                    httpMethod,
                    relativePath,
                    hasAuthorize,
                    hasAllowAnonymous);

                return Task.CompletedTask;
            });
        });

        return services;
    }

    public static void ApplyDocumentMetadata(OpenApiDocument document, JwtOptions jwtOptions)
    {
        var baseUri = jwtOptions.Issuer.TrimEnd('/');

        document.Info = new()
        {
            Title = "Identity Service API",
            Version = "v1",
            Description =
                "Decoupled, configuration-driven OAuth 2.0 / OpenID Connect Authorization Server and identity broker. " +
                "Supports Authorization Code + PKCE (S256), Refresh Token rotation, Client Credentials, Token Revocation (RFC 7009), " +
                "OIDC Discovery, JWKS, and UserInfo. " +
                "Note: POST /api/v1/auth/login is deprecated; migrate to GET/POST /oauth/authorize and POST /oauth/token " +
                "(see docs/oauth2-migration-guide.md)."
        };

        document.Components ??= new OpenApiComponents();
        document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();

        document.Components.SecuritySchemes.TryAdd(BearerSchemeId, new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.Http,
            Scheme = "bearer",
            BearerFormat = "JWT",
            Description = "Provide a JWT Access Token issued by /oauth/token or (legacy) /api/v1/auth/login."
        });

        var standardScopes = new Dictionary<string, string>
        {
            ["openid"] = "OpenID Connect identity scope (issues id_token and enables /oauth/userinfo).",
            ["profile"] = "Access user profile claims (name, preferred_username).",
            ["email"] = "Access user email claim.",
            ["offline_access"] = "Request a refresh token for offline access."
        };

        var clientCredentialsScopes = new Dictionary<string, string>
        {
            ["openid"] = "OpenID Connect scope.",
            ["profile"] = "Profile claim scope.",
            ["email"] = "Email claim scope."
        };

        document.Components.SecuritySchemes.TryAdd(OAuth2SchemeId, new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.OAuth2,
            Description = "OAuth 2.0 / OIDC flows supported by Identity Service (PKCE S256 required for Authorization Code).",
            Flows = new OpenApiOAuthFlows
            {
                AuthorizationCode = new OpenApiOAuthFlow
                {
                    AuthorizationUrl = new Uri($"{baseUri}/oauth/authorize"),
                    TokenUrl = new Uri($"{baseUri}/oauth/token"),
                    RefreshUrl = new Uri($"{baseUri}/oauth/token"),
                    Scopes = standardScopes
                },
                ClientCredentials = new OpenApiOAuthFlow
                {
                    TokenUrl = new Uri($"{baseUri}/oauth/token"),
                    Scopes = clientCredentialsScopes
                }
            }
        });
    }

    public static void ApplyOperationMetadata(
        OpenApiOperation operation,
        OpenApiDocument? document,
        string? httpMethod,
        string? relativePath,
        bool hasAuthorize,
        bool hasAllowAnonymous)
    {
        if (IsLegacyLoginEndpoint(httpMethod, relativePath))
        {
            operation.Deprecated = true;
            const string deprecationNote =
                "DEPRECATED: Use OAuth 2.0 Authorization Code + PKCE (GET/POST /oauth/authorize -> POST /oauth/token) " +
                "or Client Credentials (POST /oauth/token). See docs/oauth2-migration-guide.md for migration steps and timeline.";

            operation.Description = string.IsNullOrWhiteSpace(operation.Description)
                ? deprecationNote
                : $"{deprecationNote}\n\n{operation.Description}";
        }

        if (hasAuthorize && !hasAllowAnonymous && document is not null)
        {
            operation.Security ??= new List<OpenApiSecurityRequirement>();
            operation.Security.Add(new OpenApiSecurityRequirement
            {
                {
                    new OpenApiSecuritySchemeReference(BearerSchemeId, document),
                    new List<string>()
                }
            });
        }
    }

    private static bool IsLegacyLoginEndpoint(string? httpMethod, string? relativePath)
    {
        if (!string.Equals(httpMethod, HttpMethods.Post, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(relativePath))
        {
            return false;
        }

        var normalized = relativePath.Trim('/').ToLowerInvariant();
        return normalized is "api/v1/auth/login" or "api/v{version}/auth/login";
    }
}
