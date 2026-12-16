using Shared.Files;

namespace Server.Files;

public interface IFileService
{
    Task<FileMetadata> UploadAsync(
        Guid userId,
        string fileName,
        string? virtualPath,
        Stream source,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<FileMetadata>> GetFilesAsync(
        Guid userId,
        CancellationToken cancellationToken = default);

    Task<FileDownloadResult?> DownloadAsync(
        Guid userId,
        Guid fileId,
        CancellationToken cancellationToken = default);

    Task<bool> DeleteAsync(
        Guid userId,
        Guid fileId,
        CancellationToken cancellationToken = default);
}