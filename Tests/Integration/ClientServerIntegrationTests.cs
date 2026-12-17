using System.Net;
using System.Security.Cryptography;
using Cryptography.Common;
using global::Client.Api;
using global::Client.Authentication;
using global::Client.Services;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Server.Data;
using Server.Storage;
using Shared.Authentication;
using Shared.Files;
using Tests.Infrastructure;
using CipherMode = Cryptography.Common.CipherMode;
using PaddingMode = Cryptography.Common.PaddingMode;

namespace Tests.Integration;

public sealed class ClientServerIntegrationTests : IDisposable
{
    private const string Password = "TestPassword123";
    private const int HmacTagSize = 32;

    private readonly TestWebApplicationFactory _factory;
    private readonly HttpClient _http;
    private readonly ApiClient _api;
    private readonly FileTransferService _fileTransfer;
    private readonly DirectoryInfo _directory;

    public ClientServerIntegrationTests()
    {
        _factory = new TestWebApplicationFactory();
        _factory.InitializeDatabase();

        _http = _factory.CreateClient(
            new WebApplicationFactoryClientOptions
            {
                BaseAddress = new Uri("https://localhost"),
                AllowAutoRedirect = false,
                HandleCookies = false
            });

        _http.Timeout = Timeout.InfiniteTimeSpan;
        _api = new ApiClient(_http);
        _fileTransfer = new FileTransferService(_api);

        _directory = Directory.CreateTempSubdirectory(
            "crypto-cw-integration-");
    }

    [Theory]
    [InlineData(CipherAlgorithm.RC6, CipherMode.CBC, PaddingMode.PKCS7, 128, 131075)]
    [InlineData(CipherAlgorithm.LOKI97, CipherMode.CBC, PaddingMode.PKCS7, 192, 131075)]
    [InlineData(CipherAlgorithm.RC6, CipherMode.CTR, PaddingMode.None, 256, 65793)]
    [InlineData(CipherAlgorithm.LOKI97, CipherMode.CFB, PaddingMode.None, 128, 65793)]
    [InlineData(CipherAlgorithm.RC6, CipherMode.OFB, PaddingMode.None, 192, 17)]
    [InlineData(CipherAlgorithm.LOKI97, CipherMode.ECB, PaddingMode.ANSI_X923, 256, 0)]
    [InlineData(CipherAlgorithm.RC6, CipherMode.CBC, PaddingMode.Zero, 192, 17)]
    [InlineData(CipherAlgorithm.LOKI97, CipherMode.CBC, PaddingMode.ISO10126, 128, 31)]
    public async Task FullCycle_RestoresOriginalAndDeletesStoredFile(
        CipherAlgorithm algorithm,
        CipherMode mode,
        PaddingMode padding,
        int keySize,
        int length)
    {
        ClientSession session = await RegisterAndLoginAsync("alice");
        string token = session.Token!;

        Assert.True(session.IsAuthenticated);
        Assert.Empty(await _api.GetFilesAsync(token));

        var options = new CipherOptions
        {
            Algorithm = algorithm,
            Mode = mode,
            Padding = padding,
            KeySize = keySize
        };

        byte[] key = RandomNumberGenerator.GetBytes(keySize / 8);

        try
        {
            byte[] original = Enumerable.Range(0, length)
                .Select(i => (byte)(i % 251))
                .ToArray();

            string sourcePath = LocalPath("original.bin");
            string restoredPath = LocalPath("restored.bin");

            await File.WriteAllBytesAsync(sourcePath, original);

            FileMetadata uploaded = await _fileTransfer.UploadAsync(
                token, sourcePath, "/documents", options, key);

            Assert.NotEqual(Guid.Empty, uploaded.Id);
            Assert.Equal("original.bin", uploaded.FileName);
            Assert.Equal("/documents", uploaded.VirtualPath);
            Assert.True(uploaded.Size > original.LongLength);

            FileMetadata listed = Assert.Single(await _api.GetFilesAsync(token));

            Assert.Equal(uploaded.Id, listed.Id);
            Assert.Equal(uploaded.FileName, listed.FileName);
            Assert.Equal(uploaded.VirtualPath, listed.VirtualPath);
            Assert.Equal(uploaded.Size, listed.Size);

            Guid userId = await GetUserIdAsync("alice");
            byte[] storedContainer = await ReadStoredContainerAsync(
                userId, uploaded.Id);

            Assert.Equal(uploaded.Size, storedContainer.LongLength);
            Assert.True(storedContainer.AsSpan(0, 4).SequenceEqual("CRCW"u8));
            Assert.Equal((byte)2, storedContainer[4]);
            Assert.False(original.AsSpan().SequenceEqual(storedContainer));

            await _fileTransfer.DownloadAndDecryptAsync(
                token, uploaded.Id, restoredPath, key);

            Assert.Equal(original, await File.ReadAllBytesAsync(restoredPath));
            Assert.Equal(original, await File.ReadAllBytesAsync(sourcePath));

            await _api.DeleteFileAsync(token, uploaded.Id);

            Assert.Empty(await _api.GetFilesAsync(token));

            await AssertStatusAsync(
                HttpStatusCode.NotFound,
                () => _fileTransfer.DownloadAndDecryptAsync(
                    token, uploaded.Id, LocalPath("deleted.bin"), key));

            Assert.False(File.Exists(LocalPath("deleted.bin")));

            IFileStorage storage = _factory.Services
                .GetRequiredService<IFileStorage>();

            Assert.ThrowsAny<IOException>(() =>
            {
                using Stream deleted = storage.OpenRead(userId, uploaded.Id);
            });

            await _api.LogoutAsync(token);
            session.Clear();

            Assert.False(session.IsAuthenticated);
            Assert.Null(session.Token);

            await AssertStatusAsync(
                HttpStatusCode.Unauthorized,
                () => _api.GetFilesAsync(token));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    [Fact]
    public async Task LargeFile_RoundTripPreservesSha256()
    {
        const int bufferSize = 64 * 1024;
        const int totalSize = 8 * 1024 * 1024;

        ClientSession session = await RegisterAndLoginAsync("alice");
        string token = session.Token!;

        byte[] key = RandomNumberGenerator.GetBytes(32);

        try
        {
            string sourcePath = LocalPath("large.bin");
            string restoredPath = LocalPath("large-restored.bin");

            byte[] buffer = new byte[bufferSize];

            await using (var source = File.Create(sourcePath))
            {
                for (int written = 0; written < totalSize; written += bufferSize)
                {
                    RandomNumberGenerator.Fill(buffer);
                    await source.WriteAsync(buffer);
                }
            }

            var options = new CipherOptions
            {
                Algorithm = CipherAlgorithm.RC6,
                Mode = CipherMode.CTR,
                Padding = PaddingMode.None,
                KeySize = 256
            };

            FileMetadata uploaded = await _fileTransfer.UploadAsync(
                token, sourcePath, "/large", options, key);

            await _fileTransfer.DownloadAndDecryptAsync(
                token, uploaded.Id, restoredPath, key);

            Assert.Equal((long)totalSize, new FileInfo(restoredPath).Length);

            await using var original = File.OpenRead(sourcePath);
            await using var restored = File.OpenRead(restoredPath);

            Assert.Equal(
                await SHA256.HashDataAsync(original),
                await SHA256.HashDataAsync(restored));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    [Fact]
    public async Task ForeignUser_CannotListDownloadOrDeleteOwnersFile()
    {
        ClientSession owner = await RegisterAndLoginAsync("alice");
        ClientSession foreign = await RegisterAndLoginAsync("bob");

        byte[] key = RandomNumberGenerator.GetBytes(32);

        try
        {
            FileMetadata uploaded = await UploadSmallFileAsync(owner.Token!, key);

            Assert.Empty(await _api.GetFilesAsync(foreign.Token!));

            string foreignDestination = LocalPath("foreign.bin");

            await AssertStatusAsync(
                HttpStatusCode.NotFound,
                () => _fileTransfer.DownloadAndDecryptAsync(
                    foreign.Token!, uploaded.Id, foreignDestination, key));

            Assert.False(File.Exists(foreignDestination));

            await AssertStatusAsync(
                HttpStatusCode.NotFound,
                () => _api.DeleteFileAsync(foreign.Token!, uploaded.Id));

            FileMetadata listed = Assert.Single(
                await _api.GetFilesAsync(owner.Token!));

            Assert.Equal(uploaded.Id, listed.Id);

            string restoredPath = LocalPath("owner-restored.bin");

            await _fileTransfer.DownloadAndDecryptAsync(
                owner.Token!, uploaded.Id, restoredPath, key);

            Assert.Equal(
                await File.ReadAllBytesAsync(LocalPath("small.bin")),
                await File.ReadAllBytesAsync(restoredPath));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    [Fact]
    public async Task WrongKey_DoesNotLeavePlaintextAndCorrectKeyStillWorks()
    {
        ClientSession session = await RegisterAndLoginAsync("alice");
        string token = session.Token!;

        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] wrongKey = key.ToArray();
        wrongKey[0] ^= 1;

        try
        {
            FileMetadata uploaded = await UploadSmallFileAsync(token, key);
            string restoredPath = LocalPath("restored.bin");

            await Assert.ThrowsAsync<CryptographicException>(
                () => _fileTransfer.DownloadAndDecryptAsync(
                    token, uploaded.Id, restoredPath, wrongKey));

            Assert.False(File.Exists(restoredPath));
            Assert.Single(_directory.GetFiles());

            await _fileTransfer.DownloadAndDecryptAsync(
                token, uploaded.Id, restoredPath, key);

            Assert.Equal(
                await File.ReadAllBytesAsync(LocalPath("small.bin")),
                await File.ReadAllBytesAsync(restoredPath));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(wrongKey);
        }
    }

    [Fact]
    public async Task ModifiedStoredCiphertext_FailsIntegrityCheck()
    {
        ClientSession session = await RegisterAndLoginAsync("alice");
        string token = session.Token!;

        byte[] key = RandomNumberGenerator.GetBytes(32);

        try
        {
            FileMetadata uploaded = await UploadSmallFileAsync(token, key);
            Guid userId = await GetUserIdAsync("alice");

            byte[] tampered = await ReadStoredContainerAsync(
                userId, uploaded.Id);

            tampered[tampered.Length - HmacTagSize - 1] ^= 0x80;

            IFileStorage storage = _factory.Services
                .GetRequiredService<IFileStorage>();

            storage.Delete(userId, uploaded.Id);

            using var modified = new MemoryStream(tampered);

            long storedSize = await storage.SaveAsync(
                userId, uploaded.Id, modified);

            Assert.Equal(uploaded.Size, storedSize);

            string restoredPath = LocalPath("restored.bin");

            await Assert.ThrowsAsync<CryptographicException>(
                () => _fileTransfer.DownloadAndDecryptAsync(
                    token, uploaded.Id, restoredPath, key));

            Assert.False(File.Exists(restoredPath));
            Assert.Single(_directory.GetFiles());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    [Fact]
    public async Task ExpiredServerSession_CannotAccessFiles()
    {
        ClientSession session = await RegisterAndLoginAsync("alice");
        string token = session.Token!;

        using (var scope = _factory.Services.CreateScope())
        {
            var context = scope.ServiceProvider
                .GetRequiredService<AppDbContext>();

            var storedSession = await context.UserSessions.SingleAsync();

            storedSession.ExpiresAt = DateTime.UtcNow.AddMinutes(-1);

            await context.SaveChangesAsync();
        }

        await AssertStatusAsync(
            HttpStatusCode.Unauthorized,
            () => _api.GetFilesAsync(token));
    }

    [Fact]
    public async Task InvalidCredentialsAndDuplicateLogin_ReturnApiErrors()
    {
        await AssertStatusAsync(
            HttpStatusCode.BadRequest,
            () => _api.RegisterAsync("alice", "short"));

        await _api.RegisterAsync("alice", Password);

        await AssertStatusAsync(
            HttpStatusCode.Conflict,
            () => _api.RegisterAsync("alice", Password));

        await AssertStatusAsync(
            HttpStatusCode.Unauthorized,
            () => _api.LoginAsync("alice", "WrongPassword"));

        LoginResponse response = await _api.LoginAsync("alice", Password);

        var session = new ClientSession();
        session.Start("alice", response);

        Assert.True(session.IsAuthenticated);

        await _api.LogoutAsync(response.Token);
        session.Clear();

        Assert.False(session.IsAuthenticated);
    }

    private async Task<ClientSession> RegisterAndLoginAsync(string login)
    {
        await _api.RegisterAsync(login, Password);

        LoginResponse response = await _api.LoginAsync(login, Password);

        var session = new ClientSession();
        session.Start(login, response);

        Assert.True(session.IsAuthenticated);
        Assert.Equal(login, session.Login);
        Assert.False(string.IsNullOrWhiteSpace(session.Token));

        return session;
    }

    private async Task<FileMetadata> UploadSmallFileAsync(
        string token, byte[] key)
    {
        string path = LocalPath("small.bin");

        await File.WriteAllBytesAsync(path, new byte[] { 1, 2, 3, 4, 5 });

        return await _fileTransfer.UploadAsync(
            token, path, "/", new CipherOptions(), key);
    }

    private async Task<Guid> GetUserIdAsync(string login)
    {
        using var scope = _factory.Services.CreateScope();

        var context = scope.ServiceProvider
            .GetRequiredService<AppDbContext>();

        return await context.Users
            .Where(user => user.Login == login)
            .Select(user => user.Id)
            .SingleAsync();
    }

    private async Task<byte[]> ReadStoredContainerAsync(
        Guid userId, Guid fileId)
    {
        IFileStorage storage = _factory.Services
            .GetRequiredService<IFileStorage>();

        await using Stream source = storage.OpenRead(userId, fileId);
        using var destination = new MemoryStream();

        await source.CopyToAsync(destination);

        return destination.ToArray();
    }

    private static async Task AssertStatusAsync(
        HttpStatusCode expected,
        Func<Task> operation)
    {
        ApiException error = await Assert.ThrowsAsync<ApiException>(
            operation);

        Assert.Equal(expected, error.StatusCode);
    }

    private string LocalPath(string name) =>
        Path.Combine(_directory.FullName, name);

    public void Dispose()
    {
        _http.Dispose();

        try
        {
            _factory.Dispose();
        }
        finally
        {
            _directory.Delete(recursive: true);
        }
    }
}