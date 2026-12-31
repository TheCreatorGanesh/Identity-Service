using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace IdentityService.Application.Services;

/// <summary>
/// Cryptographic helpers for OAuth 2.0 secret/token hashing, opaque token generation, and PKCE S256 verification.
/// </summary>
public static class OAuthCryptoHelper
{
    /// <summary>
    /// Computes a lowercase hexadecimal SHA-256 hash of a client secret or refresh token.
    /// </summary>
    public static string HashSecretOrToken(string value)
    {
        ArgumentException.ThrowIfNullOrEmpty(value);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexStringLower(hash);
    }

    /// <summary>
    /// Verifies a plaintext secret/token against a stored lowercase hex SHA-256 hash in constant time.
    /// </summary>
    public static bool VerifyHash(string plaintext, string expectedHexHash)
    {
        if (string.IsNullOrEmpty(plaintext) || string.IsNullOrEmpty(expectedHexHash))
        {
            return false;
        }

        var actualBytes = Encoding.ASCII.GetBytes(HashSecretOrToken(plaintext));
        var expectedBytes = Encoding.ASCII.GetBytes(expectedHexHash.Trim().ToLowerInvariant());

        return actualBytes.Length == expectedBytes.Length
            && CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
    }

    /// <summary>
    /// Generates a cryptographically random 256-bit URL-safe opaque token.
    /// </summary>
    public static string GenerateOpaqueToken() =>
        Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    /// <summary>
    /// Validates an RFC 7636 PKCE <c>code_verifier</c> against a stored S256 <c>code_challenge</c>.
    /// </summary>
    public static bool VerifyPkceS256(string codeVerifier, string expectedCodeChallenge)
    {
        if (!IsValidCodeVerifier(codeVerifier) || string.IsNullOrWhiteSpace(expectedCodeChallenge))
        {
            return false;
        }

        var digest = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        var computedChallenge = Base64Url.EncodeToString(digest);

        var actualBytes = Encoding.ASCII.GetBytes(computedChallenge);
        var expectedBytes = Encoding.ASCII.GetBytes(expectedCodeChallenge);

        return actualBytes.Length == expectedBytes.Length
            && CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
    }

    private static bool IsValidCodeVerifier(string codeVerifier)
    {
        // RFC 7636 Section 4.1: 43..128 characters from [A-Za-z0-9-._~]
        if (string.IsNullOrEmpty(codeVerifier) || codeVerifier.Length is < 43 or > 128)
        {
            return false;
        }

        foreach (var c in codeVerifier)
        {
            var isUnreserved = (c is >= 'A' and <= 'Z')
                            || (c is >= 'a' and <= 'z')
                            || (c is >= '0' and <= '9')
                            || c is '-' or '.' or '_' or '~';
            if (!isUnreserved)
            {
                return false;
            }
        }

        return true;
    }
}
