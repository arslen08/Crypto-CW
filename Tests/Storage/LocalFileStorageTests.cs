using Microsoft.Extensions.Logging.Abstractions;
using Server.Storage;
using Xunit;

namespace Tests.Storage;

public class LocalFileStorageTests : IDisposable
{
    private readonly string _rootPath;
    private readonly IFileStorage _storage;

    public LocalFileStorageTests()
    {
        _rootPath = Directory
            .CreateTempSubdirectory("crypto-cw-storage-")
            .FullName;

        _storage = new LocalFileStorage(
            _rootPath,
            NullLogger<LocalFileStorage>.Instance);
    }

    private string GetFilePath(Guid userId, Guid fileId)
    {
        return Path.Combine(
            _rootPath,
            userId.ToString("D"),
            $"{fileId:D}.enc");
    }

    [Fact]
    public async Task SaveAsync_ShouldSaveFileAndReturnSize()
    {
        Guid userId = Guid.NewGuid();
        Guid fileId = Guid.NewGuid();

        byte[] data = Enumerable.Range(0, 200_000)
            .Select(i => (byte)(i % 251))
            .ToArray();

        using var source = new MemoryStream(data);

        long size = await _storage.SaveAsync(
            userId, fileId, source);

        string path = GetFilePath(userId, fileId);

        Assert.Equal(data.LongLength, size);
        Assert.True(File.Exists(path));
        Assert.Equal(data, await File.ReadAllBytesAsync(path));
    }

    [Fact]
    public async Task OpenRead_ShouldReturnCorrectContent()
    {
        Guid userId = Guid.NewGuid();
        Guid fileId = Guid.NewGuid();

        byte[] data = [1, 2, 3, 4, 5];

        using var source = new MemoryStream(data);

        await _storage.SaveAsync(userId, fileId, source);

        await using var result = _storage.OpenRead(
            userId, fileId);

        using var destination = new MemoryStream();

        await result.CopyToAsync(destination);

        Assert.Equal(data, destination.ToArray());
    }

    [Fact]
    public async Task Delete_ShouldRemoveFile()
    {
        Guid userId = Guid.NewGuid();
        Guid fileId = Guid.NewGuid();

        using var source = new MemoryStream([1, 2, 3]);

        await _storage.SaveAsync(userId, fileId, source);

        _storage.Delete(userId, fileId);

        Assert.False(File.Exists(GetFilePath(userId, fileId)));
    }

    [Fact]
    public void Delete_MissingFile_ShouldNotThrow()
    {
        Guid userId = Guid.NewGuid();
        Guid fileId = Guid.NewGuid();

        var exception = Record.Exception(
            () => _storage.Delete(userId, fileId));

        Assert.Null(exception);
    }

    [Fact]
    public async Task SaveAsync_ShouldSeparateUsersFiles()
    {
        Guid firstUserId = Guid.NewGuid();
        Guid secondUserId = Guid.NewGuid();
        Guid fileId = Guid.NewGuid();

        byte[] firstData = [1, 2, 3];
        byte[] secondData = [4, 5, 6];

        using var firstSource = new MemoryStream(firstData);
        using var secondSource = new MemoryStream(secondData);

        await _storage.SaveAsync(
            firstUserId, fileId, firstSource);

        await _storage.SaveAsync(
            secondUserId, fileId, secondSource);

        Assert.Equal(
            firstData,
            await File.ReadAllBytesAsync(
                GetFilePath(firstUserId, fileId)));

        Assert.Equal(
            secondData,
            await File.ReadAllBytesAsync(
                GetFilePath(secondUserId, fileId)));
    }

    [Fact]
    public async Task SaveAsync_ExistingFile_ShouldNotOverwrite()
    {
        Guid userId = Guid.NewGuid();
        Guid fileId = Guid.NewGuid();

        byte[] originalData = [1, 2, 3];

        using var firstSource = new MemoryStream(originalData);
        using var secondSource = new MemoryStream([4, 5, 6]);

        await _storage.SaveAsync(userId, fileId, firstSource);

        await Assert.ThrowsAnyAsync<IOException>(
            () => _storage.SaveAsync(
                userId, fileId, secondSource));

        string path = GetFilePath(userId, fileId);

        Assert.Equal(
            originalData,
            await File.ReadAllBytesAsync(path));

        Assert.Single(
            Directory.GetFiles(Path.GetDirectoryName(path)!));
    }

    [Fact]
    public async Task SaveAsync_Failure_ShouldRemoveTemporaryFile()
    {
        Guid userId = Guid.NewGuid();
        Guid fileId = Guid.NewGuid();

        using var source = new InterruptedStream(
            () => throw new IOException("Simulated failure."));

        await Assert.ThrowsAnyAsync<IOException>(
            () => _storage.SaveAsync(
                userId, fileId, source));

        string path = GetFilePath(userId, fileId);

        Assert.False(File.Exists(path));

        Assert.Empty(
            Directory.GetFiles(Path.GetDirectoryName(path)!));
    }

    [Fact]
    public async Task SaveAsync_Cancellation_ShouldRemoveTemporaryFile()
    {
        Guid userId = Guid.NewGuid();
        Guid fileId = Guid.NewGuid();

        using var cancellation = new CancellationTokenSource();

        using var source = new InterruptedStream(
            cancellation.Cancel);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => _storage.SaveAsync(
                userId, fileId, source, cancellation.Token));

        string path = GetFilePath(userId, fileId);

        Assert.False(File.Exists(path));

        Assert.Empty(
            Directory.GetFiles(Path.GetDirectoryName(path)!));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SaveAsync_EmptyIdentifier_ShouldBeRejected(
        bool emptyUserId)
    {
        Guid userId = emptyUserId
            ? Guid.Empty
            : Guid.NewGuid();

        Guid fileId = emptyUserId
            ? Guid.NewGuid()
            : Guid.Empty;

        using var source = new MemoryStream([1, 2, 3]);

        await Assert.ThrowsAsync<ArgumentException>(
            () => _storage.SaveAsync(
                userId, fileId, source));
    }

    private sealed class InterruptedStream : MemoryStream
    {
        private readonly Action _interrupt;

        public InterruptedStream(Action interrupt)
        {
            _interrupt = interrupt;
        }

        public override async Task CopyToAsync(
            Stream destination,
            int bufferSize,
            CancellationToken cancellationToken)
        {
            await destination.WriteAsync(
                new byte[] { 1, 2, 3 },
                cancellationToken);

            _interrupt();
        }
    }

    public void Dispose()
    {
        Directory.Delete(_rootPath, recursive: true);
    }
}