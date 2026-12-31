using System.Reflection;
using FluentAssertions;
using IdentityService.Infrastructure.Migrations;

namespace IdentityService.UnitTests.Repositories;

public sealed class OAuthMigrationEmbeddingTests
{
    [Fact]
    public void Migration003_IsEmbeddedAndDefinesAllOAuthTables()
    {
        var assembly = typeof(PostgresMigrationRunner).Assembly;
        const string resourceName = "IdentityService.Infrastructure.Migrations.003_CreateOAuthTables.sql";

        using var stream = assembly.GetManifestResourceStream(resourceName);
        stream.Should().NotBeNull();

        using var reader = new StreamReader(stream!);
        var sql = reader.ReadToEnd();

        sql.Should().Contain("CREATE TABLE IF NOT EXISTS oauth_clients");
        sql.Should().Contain("CREATE TABLE IF NOT EXISTS oauth_authorization_codes");
        sql.Should().Contain("CREATE TABLE IF NOT EXISTS oauth_refresh_tokens");
    }
}
