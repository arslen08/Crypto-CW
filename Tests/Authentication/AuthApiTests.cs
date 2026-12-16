using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Server.Data;
using Shared.Authentication;
using Tests.Infrastructure;

namespace Tests.Authentication;

public class AuthApiTests : IDisposable
{
    private const string Login = "alice";
    private const string Password = "TestPassword123";

    private readonly TestWebApplicationFactory _factory;
    private readonly HttpClient _client;

    public AuthApiTests()
    {
        _factory = new TestWebApplicationFactory();

        _factory.InitializeDatabase();

        _client = _factory.CreateClient(
            new WebApplicationFactoryClientOptions
            {
                BaseAddress = new Uri("https://localhost"),
                AllowAutoRedirect = false
            });
    }

    private async Task RegisterAsync()
    {
        using var response = await _client.PostAsJsonAsync(
            "/api/auth/register",
            new CredentialsRequest
            {
                Login = Login,
                Password = Password
            });

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
    }

    private async Task<LoginResponse> LoginAsync()
    {
        using var response = await _client.PostAsJsonAsync(
            "/api/auth/login",
            new CredentialsRequest
            {
                Login = Login,
                Password = Password
            });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var result = await response.Content
            .ReadFromJsonAsync<LoginResponse>();

        Assert.NotNull(result);

        return result!;
    }

    [Fact]
    public async Task Register_ValidData_ShouldReturn201()
    {
        await RegisterAsync();
    }

    [Fact]
    public async Task Register_DuplicateLogin_ShouldReturn409()
    {
        await RegisterAsync();

        using var response = await _client.PostAsJsonAsync(
            "/api/auth/register",
            new CredentialsRequest
            {
                Login = Login,
                Password = Password
            });

        Assert.Equal(
            HttpStatusCode.Conflict,
            response.StatusCode);
    }

    [Fact]
    public async Task Register_InvalidData_ShouldReturn400()
    {
        using var response = await _client.PostAsJsonAsync(
            "/api/auth/register",
            new CredentialsRequest
            {
                Login = Login,
                Password = "short"
            });

        Assert.Equal(
            HttpStatusCode.BadRequest,
            response.StatusCode);
    }

    [Fact]
    public async Task Login_ValidCredentials_ShouldReturnToken()
    {
        await RegisterAsync();

        var result = await LoginAsync();

        Assert.Equal(64, result.Token.Length);
        Assert.True(result.ExpiresAt > DateTime.UtcNow);
    }

    [Fact]
    public async Task Login_InvalidPassword_ShouldReturn401()
    {
        await RegisterAsync();

        using var response = await _client.PostAsJsonAsync(
            "/api/auth/login",
            new CredentialsRequest
            {
                Login = Login,
                Password = "WrongPassword"
            });

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            response.StatusCode);
    }

    [Fact]
    public async Task Logout_WithoutToken_ShouldReturn401()
    {
        using var response = await _client.PostAsync(
            "/api/auth/logout", null);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            response.StatusCode);
    }

    [Fact]
    public async Task Logout_InvalidToken_ShouldReturn401()
    {
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(
                "Bearer", "INVALID_TOKEN");

        using var response = await _client.PostAsync(
            "/api/auth/logout", null);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            response.StatusCode);
    }

    [Fact]
    public async Task Logout_ValidToken_ShouldRevokeSession()
    {
        await RegisterAsync();

        var result = await LoginAsync();

        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(
                "Bearer", result.Token);

        using var firstResponse = await _client.PostAsync(
            "/api/auth/logout", null);

        Assert.Equal(
            HttpStatusCode.NoContent,
            firstResponse.StatusCode);

        using var secondResponse = await _client.PostAsync(
            "/api/auth/logout", null);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            secondResponse.StatusCode);
    }

    [Fact]
    public async Task Logout_ExpiredToken_ShouldReturn401()
    {
        await RegisterAsync();

        var result = await LoginAsync();

        using (var scope = _factory.Services.CreateScope())
        {
            var context = scope.ServiceProvider
                .GetRequiredService<AppDbContext>();

            var session = await context.UserSessions.SingleAsync();

            session.ExpiresAt = DateTime.UtcNow.AddMinutes(-1);

            await context.SaveChangesAsync();
        }

        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(
                "Bearer", result.Token);

        using var response = await _client.PostAsync(
            "/api/auth/logout", null);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            response.StatusCode);
    }

    [Fact]
    public async Task Login_RateLimitExceeded_ShouldReturn429()
    {
        var request = new CredentialsRequest
        {
            Login = Login,
            Password = ""
        };

        for (int i = 0; i < 10; i++)
        {
            using var response = await _client.PostAsJsonAsync(
                "/api/auth/login", request);

            Assert.Equal(
                HttpStatusCode.Unauthorized,
                response.StatusCode);
        }

        using var limitedResponse = await _client.PostAsJsonAsync(
            "/api/auth/login", request);

        Assert.Equal(
            HttpStatusCode.TooManyRequests,
            limitedResponse.StatusCode);
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
    }
}