using Microsoft.EntityFrameworkCore;
using Server.Data;
using Server.Data.Entities;
using Server.Storage;
using Shared.Files;

namespace Server.Files;

public sealed class FileService : IFileService
{
    private readonly AppDbContext _context;
    private readonly IFileStorage _storage;
    private readonly ILogger<FileService> _logger;

    public FileService(
        AppDbContext context,
        IFileStorage storage,
        ILogger<FileService> logger)
    {
        _context = context;
        _storage = storage;
        _logger = logger;
    }

    public async Task<FileMetadata> UploadAsync(
        Guid userId,
        string fileName,
        string? virtualPath,
        Stream source,
        CancellationToken cancellationToken = default)
    {
        ValidateId(userId, nameof(userId));
        ValidateFileName(fileName);

        string normalizedPath = NormalizeVirtualPath(virtualPath);

        Guid fileId = Guid.NewGuid();

        long size = await _storage.SaveAsync(
            userId,
            fileId,
            source,
            cancellationToken);

        var file = new UserFile
        {
            Id = fileId,
            UserId = userId,
            FileName = fileName,
            VirtualPath = normalizedPath,
            Size = size,
            UploadedAt = DateTime.UtcNow
        };

        try
        {
            if (size <= 0)
                throw new ArgumentException("File cannot be empty.");

            _context.UserFiles.Add(file);

            await _context.SaveChangesAsync(cancellationToken);
        }
        catch
        {
            _context.Entry(file).State = EntityState.Detached;

            TryDeleteStoredFile(userId, fileId);

            throw;
        }

        return ToMetadata(file);
    }

    public async Task<IReadOnlyList<FileMetadata>> GetFilesAsync(
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        ValidateId(userId, nameof(userId));

        var files = await _context.UserFiles
            .AsNoTracking()
            .Where(file => file.UserId == userId)
            .OrderByDescending(file => file.UploadedAt)
            .ThenBy(file => file.Id)
            .ToListAsync(cancellationToken);

        return files.Select(ToMetadata).ToArray();
    }

    public async Task<FileDownloadResult?> DownloadAsync(
        Guid userId,
        Guid fileId,
        CancellationToken cancellationToken = default)
    {
        ValidateId(userId, nameof(userId));
        ValidateId(fileId, nameof(fileId));

        var file = await _context.UserFiles
            .AsNoTracking()
            .SingleOrDefaultAsync(
                file => file.Id == fileId &&
                        file.UserId == userId,
                cancellationToken);

        if (file is null)
            return null;

        try
        {
            Stream content = _storage.OpenRead(
                userId, fileId);

            return new FileDownloadResult(
                ToMetadata(file),
                content);
        }
        catch (Exception exception)
            when (exception is FileNotFoundException
                or DirectoryNotFoundException)
        {
            _logger.LogWarning(
                exception,
                "Stored file {FileId} is missing.",
                fileId);

            return null;
        }
    }

    public async Task<bool> DeleteAsync(
        Guid userId,
        Guid fileId,
        CancellationToken cancellationToken = default)
    {
        ValidateId(userId, nameof(userId));
        ValidateId(fileId, nameof(fileId));

        await using var transaction =
            await _context.Database.BeginTransactionAsync(
                cancellationToken);

        int deleted = await _context.UserFiles
            .Where(file => file.Id == fileId &&
                           file.UserId == userId)
            .ExecuteDeleteAsync(cancellationToken);

        if (deleted == 0)
            return false;

        _storage.Delete(userId, fileId);

        await transaction.CommitAsync(CancellationToken.None);

        return true;
    }

    private static FileMetadata ToMetadata(UserFile file)
    {
        return new FileMetadata(
            file.Id,
            file.FileName,
            file.VirtualPath,
            file.Size,
            DateTime.SpecifyKind(
                file.UploadedAt, DateTimeKind.Utc));
    }

    private static void ValidateId(
        Guid id,
        string parameterName)
    {
        if (id == Guid.Empty)
        {
            throw new ArgumentException(
                "Identifier cannot be empty.",
                parameterName);
        }
    }

    private static void ValidateFileName(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName) ||
            fileName.Length > 255 ||
            fileName is "." or ".." ||
            fileName.Any(character =>
                char.IsControl(character) ||
                character == '/' ||
                character == '\\'))
        {
            throw new ArgumentException(
                "Invalid file name.",
                nameof(fileName));
        }
    }

    private static string NormalizeVirtualPath(string? path)
    {
        if (string.IsNullOrEmpty(path) || path == "/")
            return "/";

        if (path.Length > 1024 ||
            !path.StartsWith('/') ||
            path.Any(character =>
                char.IsControl(character) ||
                character == '\\'))
        {
            throw new ArgumentException(
                "Invalid virtual path.",
                nameof(path));
        }

        string[] segments = path.Split(
            '/',
            StringSplitOptions.RemoveEmptyEntries);

        if (segments.Any(segment =>
            string.IsNullOrWhiteSpace(segment) ||
            segment is "." or ".."))
        {
            throw new ArgumentException(
                "Invalid virtual path.",
                nameof(path));
        }

        return "/" + string.Join('/', segments);
    }

    private void TryDeleteStoredFile(Guid userId, Guid fileId)
    {
        try
        {
            _storage.Delete(userId, fileId);
        }
        catch (Exception exception)
            when (exception is IOException
                or UnauthorizedAccessException)
        {
            _logger.LogWarning(
                exception,
                "Failed to remove stored file {FileId}.",
                fileId);
        }
    }
}