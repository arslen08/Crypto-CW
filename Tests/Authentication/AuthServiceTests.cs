using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Server.Authentication;
using Server.Data;

namespace Tests.Authentication;

public class AuthServiceTests : IDisposable
{
    private const string ValidLogin = "alice";
    private const string ValidPassword = "TestPassword123";

    private readonly SqliteConnection _connection;
    private readonly AppDbContext _context;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ISessionTokenService _tokenService;
    private readonly IAuthService _authService;

    public AuthServiceTests()
    {
        _connection = new SqliteConnection(
            "Data Source=:memory:;Foreign Keys=True");

        _connection.Open();

        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .Options;

        _context = new AppDbContext(options);

        _context.Database.Migrate();

        _passwordHasher = new Pbkdf2PasswordHasher();
        _tokenService = new SessionTokenService();

        _authService = new AuthService(
            _context,
            _passwordHasher,
            _tokenService);
    }

    private async Task RegisterUserAsync()
    {
        var result = await _authService.RegisterAsync(
            ValidLogin, ValidPassword);

        Assert.Equal(RegistrationResult.Success, result);
    }

    [Fact]
    public async Task Register_ValidData_ShouldCreateUser()
    {
        await RegisterUserAsync();

        var user = await _context.Users.SingleAsync();

        Assert.Equal(ValidLogin, user.Login);
        Assert.NotEqual(Guid.Empty, user.Id);

        Assert.True(_passwordHasher.Verify(
            ValidPassword,
            user.PasswordHash,
            user.PasswordSalt,
            user.PasswordIterations));
    }

    [Fact]
    public async Task Register_DuplicateLogin_ShouldBeRejected()
    {
        await RegisterUserAsync();

        var result = await _authService.RegisterAsync(
            ValidLogin, ValidPassword);

        Assert.Equal(
            RegistrationResult.LoginAlreadyExists, result);

        Assert.Equal(1, await _context.Users.CountAsync());
    }

    [Theory]
    [InlineData(null, ValidPassword)]
    [InlineData(ValidLogin, null)]
    [InlineData(" alice", ValidPassword)]
    [InlineData(ValidLogin, "short")]
    public async Task Register_InvalidData_ShouldBeRejected(
        string? login,
        string? password)
    {
        var result = await _authService.RegisterAsync(
            login, password);

        Assert.Equal(RegistrationResult.InvalidInput, result);
        Assert.Empty(await _context.Users.ToListAsync());
    }

    [Fact]
    public async Task Login_ValidCredentials_ShouldCreateSession()
    {
        await RegisterUserAsync();

        var result = await _authService.LoginAsync(
            ValidLogin, ValidPassword);

        Assert.NotNull(result);

        var session = await _context.UserSessions
            .AsNoTracking()
            .SingleAsync();

        var user = await _context.Users.SingleAsync();

        Assert.Equal(user.Id, session.UserId);

        Assert.True(_tokenService.TryHash(
            result.Token, out byte[] hash));

        Assert.Equal(hash, session.TokenHash);
        Assert.Equal(result.ExpiresAt, session.ExpiresAt);
        Assert.True(session.ExpiresAt > DateTime.UtcNow);
    }

    [Fact]
    public async Task Login_InvalidPassword_ShouldBeRejected()
    {
        await RegisterUserAsync();

        var result = await _authService.LoginAsync(
            ValidLogin, "WrongPassword123");

        Assert.Null(result);
        Assert.Empty(await _context.UserSessions.ToListAsync());
    }

    [Fact]
    public async Task Login_UnknownUser_ShouldBeRejected()
    {
        var result = await _authService.LoginAsync(
            "unknown", ValidPassword);

        Assert.Null(result);
        Assert.Empty(await _context.UserSessions.ToListAsync());
    }

    [Fact]
    public async Task Logout_ValidToken_ShouldDeleteSession()
    {
        await RegisterUserAsync();

        var result = await _authService.LoginAsync(
            ValidLogin, ValidPassword);

        Assert.NotNull(result);

        bool success = await _authService.LogoutAsync(result.Token);

        Assert.True(success);
        Assert.Empty(await _context.UserSessions.ToListAsync());
    }

    [Fact]
    public async Task Logout_ShouldNotDeleteOtherSessions()
    {
        await RegisterUserAsync();

        var first = await _authService.LoginAsync(
            ValidLogin, ValidPassword);

        var second = await _authService.LoginAsync(
            ValidLogin, ValidPassword);

        Assert.NotNull(first);
        Assert.NotNull(second);

        bool success = await _authService.LogoutAsync(first.Token);

        Assert.True(success);

        var remaining = await _context.UserSessions
            .AsNoTracking()
            .SingleAsync();

        Assert.True(_tokenService.TryHash(
            second.Token, out byte[] hash));

        Assert.Equal(hash, remaining.TokenHash);
    }

    [Fact]
    public async Task Logout_UnknownToken_ShouldReturnFalse()
    {
        var token = _tokenService.Generate();

        bool success = await _authService.LogoutAsync(token.Token);

        Assert.False(success);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("invalid")]
    public async Task Logout_InvalidToken_ShouldReturnFalse(
        string? token)
    {
        bool success = await _authService.LogoutAsync(token);

        Assert.False(success);
    }

    public void Dispose()
    {
        _context.Dispose();
        _connection.Dispose();
    }
}