using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Server.Data;
using Server.Data.Entities;

namespace Tests.Database;

public class DatabaseTests : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly AppDbContext _context;

    public DatabaseTests()
    {
        _connection = new SqliteConnection(
            "Data Source=:memory:;Foreign Keys=True");

        _connection.Open();

        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .Options;

        _context = new AppDbContext(options);

        _context.Database.Migrate();
    }

    private static User CreateUser(string login = "alice")
    {
        return new User
        {
            Id = Guid.NewGuid(),
            Login = login,
            PasswordHash = new byte[32],
            PasswordSalt = new byte[16],
            PasswordIterations = 600_000,
            CreatedAt = DateTime.UtcNow
        };
    }

    private async Task<User> AddUserAsync(string login = "alice")
    {
        var user = CreateUser(login);

        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        return user;
    }

    private static UserFile CreateFile(Guid userId, long size = 128)
    {
        return new UserFile
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            FileName = "document.pdf",
            VirtualPath = "/",
            Size = size,
            UploadedAt = DateTime.UtcNow
        };
    }

    private static UserSession CreateSession(Guid userId)
    {
        return new UserSession
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            TokenHash = new byte[32],
            ExpiresAt = DateTime.UtcNow.AddHours(1)
        };
    }

    [Fact]
    public async Task Migrations_ShouldBeApplied()
    {
        Assert.NotEmpty(
            await _context.Database.GetAppliedMigrationsAsync());

        Assert.Empty(
            await _context.Database.GetPendingMigrationsAsync());
    }

    [Fact]
    public async Task User_ShouldBeSaved()
    {
        var user = await AddUserAsync();

        _context.ChangeTracker.Clear();

        var saved = await _context.Users.SingleAsync();

        Assert.Equal(user.Id, saved.Id);
        Assert.Equal(user.Login, saved.Login);
        Assert.Equal(user.PasswordHash, saved.PasswordHash);
        Assert.Equal(user.PasswordSalt, saved.PasswordSalt);
        Assert.Equal(user.PasswordIterations, saved.PasswordIterations);
    }

    [Fact]
    public async Task DuplicateLogin_ShouldBeRejected()
    {
        await AddUserAsync("alice");

        _context.Users.Add(CreateUser("alice"));

        await Assert.ThrowsAsync<DbUpdateException>(
            () => _context.SaveChangesAsync());
    }

    [Fact]
    public async Task InvalidPasswordIterations_ShouldBeRejected()
    {
        var user = CreateUser();
        user.PasswordIterations = 0;

        _context.Users.Add(user);

        await Assert.ThrowsAsync<DbUpdateException>(
            () => _context.SaveChangesAsync());
    }

    [Fact]
    public async Task File_ShouldBeSavedWithOwner()
    {
        var user = await AddUserAsync();
        var file = CreateFile(user.Id);

        _context.UserFiles.Add(file);
        await _context.SaveChangesAsync();

        _context.ChangeTracker.Clear();

        var saved = await _context.UserFiles
            .Include(f => f.User)
            .SingleAsync();

        Assert.Equal(file.Id, saved.Id);
        Assert.Equal(user.Id, saved.User.Id);
        Assert.Equal(file.FileName, saved.FileName);
        Assert.Equal(file.VirtualPath, saved.VirtualPath);
        Assert.Equal(file.Size, saved.Size);
    }

    [Fact]
    public async Task FileWithNegativeSize_ShouldBeRejected()
    {
        var user = await AddUserAsync();

        _context.UserFiles.Add(CreateFile(user.Id, -1));

        await Assert.ThrowsAsync<DbUpdateException>(
            () => _context.SaveChangesAsync());
    }

    [Fact]
    public async Task FileWithoutExistingOwner_ShouldBeRejected()
    {
        _context.UserFiles.Add(CreateFile(Guid.NewGuid()));

        await Assert.ThrowsAsync<DbUpdateException>(
            () => _context.SaveChangesAsync());
    }

    [Fact]
    public async Task Session_ShouldBeSaved()
    {
        var user = await AddUserAsync();
        var session = CreateSession(user.Id);

        _context.UserSessions.Add(session);
        await _context.SaveChangesAsync();

        _context.ChangeTracker.Clear();

        var saved = await _context.UserSessions.SingleAsync();

        Assert.Equal(session.Id, saved.Id);
        Assert.Equal(user.Id, saved.UserId);
        Assert.Equal(session.TokenHash, saved.TokenHash);
    }

    [Fact]
    public async Task DuplicateTokenHash_ShouldBeRejected()
    {
        var user = await AddUserAsync();

        _context.UserSessions.Add(CreateSession(user.Id));
        await _context.SaveChangesAsync();

        _context.UserSessions.Add(CreateSession(user.Id));

        await Assert.ThrowsAsync<DbUpdateException>(
            () => _context.SaveChangesAsync());
    }

    [Fact]
    public async Task DeletingUserWithFiles_ShouldBeRejected()
    {
        var user = await AddUserAsync();

        _context.UserFiles.Add(CreateFile(user.Id));
        await _context.SaveChangesAsync();

        _context.ChangeTracker.Clear();

        var savedUser = await _context.Users.SingleAsync();

        _context.Users.Remove(savedUser);

        await Assert.ThrowsAsync<DbUpdateException>(
            () => _context.SaveChangesAsync());
    }

    [Fact]
    public async Task DeletingUser_ShouldDeleteSessions()
    {
        var user = await AddUserAsync();

        _context.UserSessions.Add(CreateSession(user.Id));
        await _context.SaveChangesAsync();

        _context.ChangeTracker.Clear();

        var savedUser = await _context.Users.SingleAsync();

        _context.Users.Remove(savedUser);
        await _context.SaveChangesAsync();

        Assert.Empty(await _context.Users.ToListAsync());
        Assert.Empty(await _context.UserSessions.ToListAsync());
    }

    public void Dispose()
    {
        _context.Dispose();
        _connection.Dispose();
    }
}