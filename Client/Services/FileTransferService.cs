using Client.Api;
using Cryptography.Common;
using Shared.Files;

namespace Client.Services;

public sealed class FileTransferService
{
    private const int BufferSize = 64 * 1024;
    private const long MaxEncryptedFileSize = 100L * 1024 * 1024;

    private readonly ApiClient _api;

    public FileTransferService(ApiClient api)
    {
        _api = api;
    }

    public async Task<FileMetadata> UploadAsync(
        string token,
        string sourcePath,
        string? virtualPath,
        CipherOptions options,
        ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);
        ArgumentNullException.ThrowIfNull(options);
        options.ValidateKey(key.Span);

        cancellationToken.ThrowIfCancellationRequested();

        string fullPath = Path.GetFullPath(sourcePath);
        string fileName = Path.GetFileName(fullPath);

        await using var source = new FileStream(
            fullPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            BufferSize,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        if (source.Length > MaxEncryptedFileSize)
        {
            throw new IOException(
                "Исходный файл превышает ограничение сервера в 100 МиБ.");
        }

        await using FileStream encrypted = CreateTemporaryContainer();

        await CipherContext.EncryptAsync(
            source, encrypted, options, key, cancellationToken);

        await encrypted.FlushAsync(cancellationToken);

        if (encrypted.Length > MaxEncryptedFileSize)
        {
            throw new IOException(
                "Размер зашифрованного контейнера превышает 100 МиБ.");
        }

        encrypted.Position = 0;

        return await _api.UploadFileAsync(
            token, fileName, virtualPath, encrypted, cancellationToken);
    }

    public async Task DownloadAndDecryptAsync(
        string token,
        Guid fileId,
        string destinationPath,
        ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);

        if (fileId == Guid.Empty)
        {
            throw new ArgumentException(
                "Идентификатор файла не может быть пустым.", nameof(fileId));
        }

        cancellationToken.ThrowIfCancellationRequested();

        string fullPath = Path.GetFullPath(destinationPath);
        string directory = Path.GetDirectoryName(fullPath)
            ?? throw new ArgumentException(
                "Не удалось определить каталог назначения.", nameof(destinationPath));

        if (!Directory.Exists(directory))
            throw new DirectoryNotFoundException("Каталог назначения не существует.");

        if (File.Exists(fullPath) || Directory.Exists(fullPath))
            throw new IOException("Путь назначения уже занят.");

        await using FileStream encrypted = CreateTemporaryContainer();

        await _api.DownloadFileAsync(
            token, fileId, encrypted, cancellationToken);

        await encrypted.FlushAsync(cancellationToken);

        if (encrypted.Length > MaxEncryptedFileSize)
        {
            throw new InvalidDataException(
                "Размер полученного контейнера превышает 100 МиБ.");
        }

        encrypted.Position = 0;

        string temporaryPath = Path.Combine(
            directory, ".crypto-cw-" + Path.GetRandomFileName());

        bool temporaryCreated = false;

        try
        {
            await using (FileStream output = OpenTemporaryFile(
                temporaryPath, deleteOnClose: false))
            {
                temporaryCreated = true;

                await CipherContext.DecryptAsync(
                    encrypted, output, key, cancellationToken);

                await output.FlushAsync(cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();

            File.Move(temporaryPath, fullPath, overwrite: false);
            temporaryCreated = false;
        }
        finally
        {
            if (temporaryCreated)
                File.Delete(temporaryPath);
        }
    }

    private static FileStream CreateTemporaryContainer()
    {
        string path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());

        return OpenTemporaryFile(path, deleteOnClose: true);
    }

    private static FileStream OpenTemporaryFile(
        string path, bool deleteOnClose)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            BufferSize = BufferSize,
            Options = FileOptions.Asynchronous |
                (deleteOnClose ? FileOptions.DeleteOnClose : FileOptions.None)
        };

        if (OperatingSystem.IsLinux() ||
            OperatingSystem.IsMacOS() ||
            OperatingSystem.IsFreeBSD())
        {
            options.UnixCreateMode =
                UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(path, options);
    }
}