using FluentAssertions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using IdentityService.Core.Configuration;
using IdentityService.Core.Interfaces;
using IdentityService.Infrastructure.DI;
using IdentityService.Infrastructure.Migrations;
using IdentityService.Infrastructure.Persistence;
using IdentityService.Infrastructure.Repositories;

namespace IdentityService.UnitTests.DependencyInjection;

public sealed class InfrastructureRegistrationTests
{
    [Fact]
    public void AddIdentityServiceInfrastructure_RegistersOAuthPersistenceServices()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:PostgreSQL"] = "Host=localhost;Port=5432;Database=identity_test;Username=postgres;Password=postgres"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.Configure<AuthAppSettings>(config);
        services.AddIdentityServiceInfrastructure(config);

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();

        provider.GetRequiredService<PostgresMigrationRunner>().Should().NotBeNull();
        provider.GetRequiredService<IDbConnectionFactory>().Should().BeOfType<NpgsqlConnectionFactory>();
        scope.ServiceProvider.GetRequiredService<IIdentityUserRepository>().Should().BeOfType<PostgresIdentityUserRepository>();
        scope.ServiceProvider.GetRequiredService<IOAuthClientRepository>().Should().BeOfType<PostgresOAuthClientRepository>();
        scope.ServiceProvider.GetRequiredService<IOAuthAuthorizationCodeRepository>().Should().BeOfType<PostgresOAuthAuthorizationCodeRepository>();
        scope.ServiceProvider.GetRequiredService<IOAuthRefreshTokenRepository>().Should().BeOfType<PostgresOAuthRefreshTokenRepository>();
    }
}
