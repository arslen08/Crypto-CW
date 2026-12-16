using Shared.Files;

namespace Server.Files;

public sealed record FileDownloadResult(
    FileMetadata Metadata,
    Stream Content);