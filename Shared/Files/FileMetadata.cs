namespace Shared.Files;

public sealed record FileMetadata(
    Guid Id,
    string FileName,
    string VirtualPath,
    long Size,
    DateTime UploadedAt);