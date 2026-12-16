using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Server.Data;
using Server.Data.Entities;

namespace Server.Authentication;

public sealed class AuthService : IAuthService
{
    private const int MaxLoginLength = 64;
    private const int MinPasswordLength = 15;
    private const int MaxPasswordLength = 128;
    private const int SessionLifetimeHours = 1;

    private const int SqliteUniqueConstraint = 2067;

    private readonly AppDbContext _context;
    private readonly IPasswordHasher _passwordHasher;
    private readonly ISessionTokenService _tokenService;

    public AuthService(
        AppDbContext context,
        IPasswordHasher passwordHasher,
        ISessionTokenService tokenService)
    {
        _context = context;
        _passwordHasher = passwordHasher;
        _tokenService = tokenService;
    }

    public async Task<RegistrationResult> RegisterAsync(
        string? login,
        string? password,
        CancellationToken cancellationToken = default)
    {
        if (login is null || password is null ||
            !IsValidLogin(login) ||
            password.Length < MinPasswordLength ||
            password.Length > MaxPasswordLength)
        {
            return RegistrationResult.InvalidInput;
        }

        bool exists = await _context.Users.AnyAsync(
            user => user.Login == login,
            cancellationToken);

        if (exists)
            return RegistrationResult.LoginAlreadyExists;

        PasswordHashResult result = _passwordHasher.Hash(password);

        var user = new User
        {
            Id = Guid.NewGuid(),
            Login = login,
            PasswordHash = result.Hash,
            PasswordSalt = result.Salt,
            PasswordIterations = result.Iterations,
            CreatedAt = DateTime.UtcNow
        };

        _context.Users.Add(user);

        try
        {
            await _context.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException exception)
            when (exception.InnerException is SqliteException
            {
                SqliteExtendedErrorCode: SqliteUniqueConstraint
            })
        {
            _context.Entry(user).State = EntityState.Detached;

            return RegistrationResult.LoginAlreadyExists;
        }

        return RegistrationResult.Success;
    }

    public async Task<LoginResult?> LoginAsync(
        string? login,
        string? password,
        CancellationToken cancellationToken = default)
    {
        if (login is null || password is null ||
            !IsValidLogin(login) ||
            password.Length == 0 ||
            password.Length > MaxPasswordLength)
        {
            return null;
        }

        var user = await _context.Users
            .AsNoTracking()
            .SingleOrDefaultAsync(
                user => user.Login == login,
                cancellationToken);

        if (user is null)
        {
            _passwordHasher.Hash(password);
            return null;
        }

        bool passwordValid = _passwordHasher.Verify(
            password,
            user.PasswordHash,
            user.PasswordSalt,
            user.PasswordIterations);

        if (!passwordValid)
            return null;

        SessionTokenResult result = _tokenService.Generate();

        DateTime expiresAt = DateTime.UtcNow
            .AddHours(SessionLifetimeHours);

        var session = new UserSession
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = result.TokenHash,
            ExpiresAt = expiresAt
        };

        _context.UserSessions.Add(session);

        await _context.SaveChangesAsync(cancellationToken);

        return new LoginResult(result.Token, expiresAt);
    }

    public async Task<bool> LogoutAsync(
        string? token,
        CancellationToken cancellationToken = default)
    {
        if (!_tokenService.TryHash(token, out byte[] hash))
            return false;

        int deleted = await _context.UserSessions
            .Where(session => session.TokenHash.SequenceEqual(hash))
            .ExecuteDeleteAsync(cancellationToken);

        return deleted > 0;
    }

    private static bool IsValidLogin(string login)
    {
        return !string.IsNullOrWhiteSpace(login) &&
               login.Length <= MaxLoginLength &&
               login == login.Trim();
    }
}