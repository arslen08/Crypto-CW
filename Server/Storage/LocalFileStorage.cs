namespace Server.Storage;

public sealed class LocalFileStorage : IFileStorage
{
    private const int BufferSize = 81920;

    private readonly string _rootPath;
    private readonly ILogger<LocalFileStorage> _logger;

    public LocalFileStorage(
        string rootPath,
        ILogger<LocalFileStorage> logger)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);

        _rootPath = Path.GetFullPath(rootPath);
        _logger = logger;
    }

    public async Task<long> SaveAsync(
        Guid userId,
        Guid fileId,
        Stream source,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);

        if (!source.CanRead)
            throw new ArgumentException("Stream must be readable.");

        cancellationToken.ThrowIfCancellationRequested();

        string filePath = GetFilePath(userId, fileId);

        string directory = Path.GetDirectoryName(filePath)!;

        Directory.CreateDirectory(directory);

        string temporaryPath =
            $"{filePath}.{Guid.NewGuid():N}.tmp";

        bool temporaryCreated = false;

        try
        {
            long size;

            await using (var destination = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                BufferSize,
                FileOptions.Asynchronous))
            {
                temporaryCreated = true;

                await source.CopyToAsync(
                    destination,
                    BufferSize,
                    cancellationToken);

                await destination.FlushAsync(cancellationToken);

                size = destination.Length;
            }

            cancellationToken.ThrowIfCancellationRequested();

            File.Move(
                temporaryPath,
                filePath,
                overwrite: false);

            return size;
        }
        catch
        {
            if (temporaryCreated)
                DeleteTemporaryFile(temporaryPath);

            throw;
        }
    }

    public Stream OpenRead(Guid userId, Guid fileId)
    {
        string filePath = GetFilePath(userId, fileId);

        return new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            BufferSize,
            FileOptions.Asynchronous |
            FileOptions.SequentialScan);
    }

    public void Delete(Guid userId, Guid fileId)
    {
        string filePath = GetFilePath(userId, fileId);

        try
        {
            File.Delete(filePath);
        }
        catch (DirectoryNotFoundException)
        {
        }
    }

    private string GetFilePath(Guid userId, Guid fileId)
    {
        if (userId == Guid.Empty)
            throw new ArgumentException(
                "User ID cannot be empty.", nameof(userId));

        if (fileId == Guid.Empty)
            throw new ArgumentException(
                "File ID cannot be empty.", nameof(fileId));

        return Path.Combine(
            _rootPath,
            userId.ToString("D"),
            $"{fileId:D}.enc");
    }

    private void DeleteTemporaryFile(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception exception)
            when (exception is IOException
                or UnauthorizedAccessException)
        {
            _logger.LogWarning(
                exception,
                "Failed to delete temporary file.");
        }
    }
}