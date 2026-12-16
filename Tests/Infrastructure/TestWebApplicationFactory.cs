using System.Data.Common;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Server.Controllers;
using Server.Data;
using Server.Storage;

namespace Tests.Infrastructure;

public sealed class TestWebApplicationFactory
    : WebApplicationFactory<AuthController>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<
                IDbContextOptionsConfiguration<AppDbContext>>();

            services.RemoveAll<DbContextOptions<AppDbContext>>();
            services.RemoveAll<AppDbContext>();
            services.RemoveAll<DbConnection>();

            services.AddSingleton<DbConnection>(_ =>
            {
                var connection = new SqliteConnection(
                    "Data Source=:memory:;Foreign Keys=True");

                connection.Open();

                return connection;
            });

            services.AddDbContext<AppDbContext>((provider, options) =>
            {
                var connection = provider
                    .GetRequiredService<DbConnection>();

                options.UseSqlite(connection);
            });

            services.RemoveAll<IFileStorage>();

            services.AddSingleton<TemporaryStorageDirectory>(
                _ => new TemporaryStorageDirectory());

            services.AddSingleton<IFileStorage>(provider =>
            {
                var directory = provider
                    .GetRequiredService<TemporaryStorageDirectory>();

                var logger = provider
                    .GetRequiredService<ILogger<LocalFileStorage>>();

                return new LocalFileStorage(
                    directory.RootPath,
                    logger);
            });
        });
    }

    public void InitializeDatabase()
    {
        using var scope = Services.CreateScope();

        var context = scope.ServiceProvider
            .GetRequiredService<AppDbContext>();

        context.Database.Migrate();
    }

    private sealed class TemporaryStorageDirectory : IDisposable
    {
        public string RootPath { get; } = Directory
            .CreateTempSubdirectory("crypto-cw-api-")
            .FullName;

        public void Dispose()
        {
            if (Directory.Exists(RootPath))
                Directory.Delete(RootPath, recursive: true);
        }
    }
}