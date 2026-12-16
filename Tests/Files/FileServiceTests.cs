using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Server.Data;
using Server.Data.Entities;
using Server.Files;
using Server.Storage;
using Shared.Files;

namespace Tests.Files;

public class FileServiceTests : IDisposable
{
    private readonly string _rootPath;
    private readonly SqliteConnection _connection;
    private readonly AppDbContext _context;
    private readonly IFileStorage _storage;
    private readonly IFileService _service;

    private static readonly byte[] DefaultContent = [1, 2, 3, 4, 5];

    public FileServiceTests()
    {
        _rootPath = Directory
            .CreateTempSubdirectory("crypto-cw-files-")
            .FullName;

        _connection = new SqliteConnection(
            "Data Source=:memory:;Foreign Keys=True");

        _connection.Open();

        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .Options;

        _context = new AppDbContext(options);

        _context.Database.Migrate();

        _storage = new LocalFileStorage(
            _rootPath,
            NullLogger<LocalFileStorage>.Instance);

        _service = new FileService(
            _context,
            _storage,
            NullLogger<FileService>.Instance);
    }

    private async Task<User> CreateUserAsync(string login = "alice")
    {
        var user = new User
        {
            Id = Guid.NewGuid(),
            Login = login,
            PasswordHash = new byte[32],
            PasswordSalt = new byte[16],
            PasswordIterations = 600_000,
            CreatedAt = DateTime.UtcNow
        };

        _context.Users.Add(user);

        await _context.SaveChangesAsync();

        return user;
    }

    private async Task<FileMetadata> UploadAsync(
        Guid userId,
        string fileName = "document.pdf",
        string? virtualPath = "/",
        byte[]? data = null)
    {
        using var source = new MemoryStream(
            data ?? DefaultContent);

        return await _service.UploadAsync(
            userId,
            fileName,
            virtualPath,
            source);
    }

    private string GetFilePath(Guid userId, Guid fileId)
    {
        return Path.Combine(
            _rootPath,
            userId.ToString("D"),
            $"{fileId:D}.enc");
    }

    [Fact]
    public async Task Upload_ShouldSaveFileAndMetadata()
    {
        var user = await CreateUserAsync();

        var result = await UploadAsync(
            user.Id,
            "document.pdf",
            "/Documents/");

        var saved = await _context.UserFiles
            .AsNoTracking()
            .SingleAsync();

        Assert.Equal(result.Id, saved.Id);
        Assert.Equal(user.Id, saved.UserId);
        Assert.Equal("document.pdf", saved.FileName);
        Assert.Equal("/Documents", saved.VirtualPath);
        Assert.Equal(DefaultContent.LongLength, saved.Size);

        string path = GetFilePath(user.Id, result.Id);

        Assert.True(File.Exists(path));

        Assert.Equal(
            DefaultContent,
            await File.ReadAllBytesAsync(path));
    }

    [Fact]
    public async Task GetFiles_ShouldReturnOnlyOwnersFiles()
    {
        var firstUser = await CreateUserAsync("alice");
        var secondUser = await CreateUserAsync("bob");

        var firstFile = await UploadAsync(firstUser.Id);
        await UploadAsync(secondUser.Id);

        var files = await _service.GetFilesAsync(firstUser.Id);

        var result = Assert.Single(files);

        Assert.Equal(firstFile.Id, result.Id);
    }

    [Fact]
    public async Task Download_OwnFile_ShouldReturnContent()
    {
        var user = await CreateUserAsync();
        var file = await UploadAsync(user.Id);

        var result = await _service.DownloadAsync(
            user.Id, file.Id);

        Assert.NotNull(result);

        await using var content = result.Content;

        using var destination = new MemoryStream();

        await content.CopyToAsync(destination);

        Assert.Equal(file.Id, result.Metadata.Id);
        Assert.Equal(DefaultContent, destination.ToArray());
    }

    [Fact]
    public async Task Download_ForeignFile_ShouldReturnNull()
    {
        var owner = await CreateUserAsync("alice");
        var otherUser = await CreateUserAsync("bob");

        var file = await UploadAsync(owner.Id);

        var result = await _service.DownloadAsync(
            otherUser.Id, file.Id);

        Assert.Null(result);
    }

    [Fact]
    public async Task Download_MissingStoredFile_ShouldReturnNull()
    {
        var user = await CreateUserAsync();
        var file = await UploadAsync(user.Id);

        _storage.Delete(user.Id, file.Id);

        var result = await _service.DownloadAsync(
            user.Id, file.Id);

        Assert.Null(result);
    }

    [Fact]
    public async Task Delete_OwnFile_ShouldRemoveFileAndMetadata()
    {
        var user = await CreateUserAsync();
        var file = await UploadAsync(user.Id);

        bool result = await _service.DeleteAsync(
            user.Id, file.Id);

        Assert.True(result);

        Assert.False(await _context.UserFiles
            .AnyAsync(item => item.Id == file.Id));

        Assert.False(
            File.Exists(GetFilePath(user.Id, file.Id)));
    }

    [Fact]
    public async Task Delete_ForeignFile_ShouldReturnFalse()
    {
        var owner = await CreateUserAsync("alice");
        var otherUser = await CreateUserAsync("bob");

        var file = await UploadAsync(owner.Id);

        bool result = await _service.DeleteAsync(
            otherUser.Id, file.Id);

        Assert.False(result);

        Assert.True(await _context.UserFiles
            .AnyAsync(item => item.Id == file.Id));

        Assert.True(
            File.Exists(GetFilePath(owner.Id, file.Id)));
    }

    [Fact]
    public async Task Delete_MissingFile_ShouldReturnFalse()
    {
        var user = await CreateUserAsync();

        bool result = await _service.DeleteAsync(
            user.Id, Guid.NewGuid());

        Assert.False(result);
    }

    [Fact]
    public async Task Upload_EmptyFile_ShouldBeRejected()
    {
        var user = await CreateUserAsync();

        using var source = new MemoryStream();

        await Assert.ThrowsAsync<ArgumentException>(
            () => _service.UploadAsync(
                user.Id, "empty.enc", "/", source));

        Assert.Empty(await _context.UserFiles.ToListAsync());

        Assert.Empty(Directory.GetFiles(
            _rootPath,
            "*",
            SearchOption.AllDirectories));
    }

    [Fact]
    public async Task Upload_UnknownUser_ShouldRemoveStoredFile()
    {
        Guid unknownUserId = Guid.NewGuid();

        using var source = new MemoryStream(DefaultContent);

        await Assert.ThrowsAsync<DbUpdateException>(
            () => _service.UploadAsync(
                unknownUserId,
                "document.pdf",
                "/",
                source));

        Assert.Empty(await _context.UserFiles.ToListAsync());

        Assert.Empty(Directory.GetFiles(
            _rootPath,
            "*",
            SearchOption.AllDirectories));
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("../secret.txt")]
    [InlineData("folder\\document.pdf")]
    public async Task Upload_InvalidFileName_ShouldBeRejected(
        string fileName)
    {
        var user = await CreateUserAsync();

        using var source = new MemoryStream(DefaultContent);

        await Assert.ThrowsAsync<ArgumentException>(
            () => _service.UploadAsync(
                user.Id, fileName, "/", source));

        Assert.Empty(await _context.UserFiles.ToListAsync());

        Assert.Empty(Directory.GetFiles(
            _rootPath,
            "*",
            SearchOption.AllDirectories));
    }

    [Theory]
    [InlineData("Documents")]
    [InlineData("/../Documents")]
    [InlineData("/Documents/../Work")]
    [InlineData("/Documents\\Work")]
    public async Task Upload_InvalidVirtualPath_ShouldBeRejected(
        string virtualPath)
    {
        var user = await CreateUserAsync();

        using var source = new MemoryStream(DefaultContent);

        await Assert.ThrowsAsync<ArgumentException>(
            () => _service.UploadAsync(
                user.Id,
                "document.pdf",
                virtualPath,
                source));

        Assert.Empty(await _context.UserFiles.ToListAsync());

        Assert.Empty(Directory.GetFiles(
            _rootPath,
            "*",
            SearchOption.AllDirectories));
    }

    [Fact]
    public async Task Delete_StorageFailure_ShouldRollbackMetadata()
    {
        var user = await CreateUserAsync();
        var file = await UploadAsync(user.Id);

        var failingService = new FileService(
            _context,
            new FailingDeleteStorage(_storage),
            NullLogger<FileService>.Instance);

        await Assert.ThrowsAsync<IOException>(
            () => failingService.DeleteAsync(
                user.Id, file.Id));

        Assert.True(await _context.UserFiles
            .AsNoTracking()
            .AnyAsync(item => item.Id == file.Id));

        Assert.True(
            File.Exists(GetFilePath(user.Id, file.Id)));
    }

    private sealed class FailingDeleteStorage : IFileStorage
    {
        private readonly IFileStorage _inner;

        public FailingDeleteStorage(IFileStorage inner)
        {
            _inner = inner;
        }

        public Task<long> SaveAsync(
            Guid userId,
            Guid fileId,
            Stream source,
            CancellationToken cancellationToken = default)
        {
            return _inner.SaveAsync(
                userId,
                fileId,
                source,
                cancellationToken);
        }

        public Stream OpenRead(Guid userId, Guid fileId)
        {
            return _inner.OpenRead(userId, fileId);
        }

        public void Delete(Guid userId, Guid fileId)
        {
            throw new IOException("Simulated storage failure.");
        }
    }

    public void Dispose()
    {
        _context.Dispose();
        _connection.Dispose();

        Directory.Delete(_rootPath, recursive: true);
    }
}