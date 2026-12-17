using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using Cryptography.Common;
using global::Client.Api;
using global::Client.Services;
using Shared.Common;
using Shared.Files;
using CipherMode = Cryptography.Common.CipherMode;
using PaddingMode = Cryptography.Common.PaddingMode;

namespace Tests.Client;

public sealed class FileTransferServiceTests : IDisposable
{
    private const string Token = "test-session-token";

    private static readonly Guid FileId =
        Guid.Parse("1542a890-00bb-4a2d-b3c1-3db7c4043d00");

    private readonly DirectoryInfo _directory =
        Directory.CreateTempSubdirectory("crypto-cw-client-");

    [Theory]
    [InlineData(CipherAlgorithm.RC6, CipherMode.CBC, PaddingMode.PKCS7, 128, 131075)]
    [InlineData(CipherAlgorithm.LOKI97, CipherMode.CBC, PaddingMode.PKCS7, 192, 131075)]
    [InlineData(CipherAlgorithm.RC6, CipherMode.CTR, PaddingMode.None, 256, 65793)]
    [InlineData(CipherAlgorithm.LOKI97, CipherMode.CTR, PaddingMode.None, 256, 65793)]
    [InlineData(CipherAlgorithm.RC6, CipherMode.CBC, PaddingMode.PKCS7, 256, 0)]
    public async Task UploadAndDownload_RestoresOriginalFile(
        CipherAlgorithm algorithm,
        CipherMode mode,
        PaddingMode padding,
        int keySize,
        int length)
    {
        byte[] original = Enumerable.Range(0, length)
            .Select(i => (byte)(i % 251))
            .ToArray();

        byte[] key = RandomNumberGenerator.GetBytes(keySize / 8);

        var options = new CipherOptions
        {
            Algorithm = algorithm,
            Mode = mode,
            Padding = padding,
            KeySize = keySize
        };

        string sourcePath = FilePath("original.bin");
        string destinationPath = FilePath("restored.bin");

        await File.WriteAllBytesAsync(sourcePath, original);

        byte[]? storedContainer = null;

        using HttpClient http = CreateHttpClient(async (request, cancellationToken) =>
        {
            if (request.Method == HttpMethod.Post)
            {
                Assert.Equal("/api/files", request.RequestUri!.AbsolutePath);
                Assert.Equal(
                    "?fileName=original.bin&virtualPath=%2Fdocuments",
                    request.RequestUri.Query);

                var content = Assert.IsType<StreamContent>(request.Content);

                Assert.Equal(
                    "application/octet-stream", content.Headers.ContentType?.MediaType);

                byte[] container = await content.ReadAsByteArrayAsync(cancellationToken);

                Assert.True(container.AsSpan(0, 4).SequenceEqual("CRCW"u8));
                Assert.Equal((byte)2, container[4]);
                Assert.False(original.AsSpan().SequenceEqual(container));

                storedContainer = container;

                return JsonResponse(HttpStatusCode.Created, new FileMetadata(
                    FileId,
                    "original.bin",
                    "/documents",
                    container.LongLength,
                    DateTime.UtcNow));
            }

            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal($"/api/files/{FileId:D}", request.RequestUri!.AbsolutePath);

            return ContainerResponse(
                storedContainer ?? throw new InvalidOperationException("No upload."));
        });

        var service = new FileTransferService(new ApiClient(http));

        FileMetadata metadata = await service.UploadAsync(
            Token, sourcePath, "/documents", options, key);

        Assert.Equal(FileId, metadata.Id);
        Assert.NotNull(storedContainer);
        Assert.Equal(storedContainer!.LongLength, metadata.Size);

        await service.DownloadAndDecryptAsync(
            Token, metadata.Id, destinationPath, key);

        Assert.Equal(original, await File.ReadAllBytesAsync(destinationPath));
        Assert.Equal(original, await File.ReadAllBytesAsync(sourcePath));
        Assert.Equal(2, _directory.GetFiles().Length);
    }

    [Fact]
    public async Task DownloadWithWrongKey_DoesNotCreateFile()
    {
        byte[] correctKey = RandomNumberGenerator.GetBytes(32);
        byte[] wrongKey = correctKey.ToArray();
        wrongKey[0] ^= 1;

        byte[] encrypted = await CreateContainerAsync(correctKey);

        using HttpClient http = CreateHttpClient((_, _) =>
            Task.FromResult(ContainerResponse(encrypted)));

        var service = new FileTransferService(new ApiClient(http));
        string destinationPath = FilePath("restored.bin");

        await Assert.ThrowsAsync<CryptographicException>(
            () => service.DownloadAndDecryptAsync(
                Token, FileId, destinationPath, wrongKey));

        Assert.False(File.Exists(destinationPath));
        Assert.Empty(_directory.GetFiles());
    }

    [Fact]
    public async Task DownloadWithModifiedContainer_DoesNotCreateFile()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] encrypted = await CreateContainerAsync(key);
        encrypted[^1] ^= 1;

        using HttpClient http = CreateHttpClient((_, _) =>
            Task.FromResult(ContainerResponse(encrypted)));

        var service = new FileTransferService(new ApiClient(http));
        string destinationPath = FilePath("restored.bin");

        await Assert.ThrowsAsync<CryptographicException>(
            () => service.DownloadAndDecryptAsync(
                Token, FileId, destinationPath, key));

        Assert.False(File.Exists(destinationPath));
        Assert.Empty(_directory.GetFiles());
    }

    [Fact]
    public async Task DownloadWithTruncatedContainer_DoesNotCreateFile()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] encrypted = await CreateContainerAsync(key);

        using HttpClient http = CreateHttpClient((_, _) =>
            Task.FromResult(ContainerResponse(encrypted[..^1])));

        var service = new FileTransferService(new ApiClient(http));
        string destinationPath = FilePath("restored.bin");

        await Assert.ThrowsAsync<InvalidDataException>(
            () => service.DownloadAndDecryptAsync(
                Token, FileId, destinationPath, key));

        Assert.False(File.Exists(destinationPath));
        Assert.Empty(_directory.GetFiles());
    }

    [Fact]
    public async Task DownloadWhenDestinationAppearsDuringTransfer_DoesNotOverwrite()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] encrypted = await CreateContainerAsync(key);
        byte[] existing = [1, 2, 3];
        string destinationPath = FilePath("restored.bin");

        using HttpClient http = CreateHttpClient(async (_, cancellationToken) =>
        {
            await File.WriteAllBytesAsync(
                destinationPath, existing, cancellationToken);

            return ContainerResponse(encrypted);
        });

        var service = new FileTransferService(new ApiClient(http));

        await Assert.ThrowsAsync<IOException>(
            () => service.DownloadAndDecryptAsync(
                Token, FileId, destinationPath, key));

        Assert.Equal(existing, await File.ReadAllBytesAsync(destinationPath));
        Assert.Single(_directory.GetFiles());
    }

    [Fact]
    public async Task DownloadToExistingFile_PreservesExistingContent()
    {
        byte[] existing = [1, 2, 3];
        byte[] key = RandomNumberGenerator.GetBytes(32);
        string destinationPath = FilePath("existing.bin");

        await File.WriteAllBytesAsync(destinationPath, existing);

        using HttpClient http = CreateNoRequestClient();

        var service = new FileTransferService(new ApiClient(http));

        await Assert.ThrowsAsync<IOException>(
            () => service.DownloadAndDecryptAsync(
                Token, FileId, destinationPath, key));

        Assert.Equal(existing, await File.ReadAllBytesAsync(destinationPath));
        Assert.Single(_directory.GetFiles());
    }

    [Fact]
    public async Task UploadWithInvalidKey_DoesNotContactServer()
    {
        string sourcePath = FilePath("source.bin");
        await File.WriteAllBytesAsync(sourcePath, new byte[] { 1, 2, 3 });

        using HttpClient http = CreateNoRequestClient();

        var service = new FileTransferService(new ApiClient(http));

        await Assert.ThrowsAsync<ArgumentException>(
            () => service.UploadAsync(
                Token, sourcePath, "/", new CipherOptions(), new byte[5]));

        Assert.Equal(new byte[] { 1, 2, 3 },
            await File.ReadAllBytesAsync(sourcePath));

        Assert.Single(_directory.GetFiles());
    }

    [Fact]
    public async Task DownloadWithServerError_DoesNotCreateFile()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);

        using HttpClient http = CreateHttpClient((_, _) =>
            Task.FromResult(JsonResponse(
                HttpStatusCode.NotFound, new ErrorResponse("File not found."))));

        var service = new FileTransferService(new ApiClient(http));
        string destinationPath = FilePath("restored.bin");

        ApiException error = await Assert.ThrowsAsync<ApiException>(
            () => service.DownloadAndDecryptAsync(
                Token, FileId, destinationPath, key));

        Assert.Equal(HttpStatusCode.NotFound, error.StatusCode);

        Assert.False(File.Exists(destinationPath));
        Assert.Empty(_directory.GetFiles());
    }

    [Fact]
    public async Task DownloadWhenCancelled_DoesNotCreateFile()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        using var cancellation = new CancellationTokenSource();

        cancellation.Cancel();

        using HttpClient http = CreateNoRequestClient();

        var service = new FileTransferService(new ApiClient(http));
        string destinationPath = FilePath("restored.bin");

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => service.DownloadAndDecryptAsync(
                Token, FileId, destinationPath, key, cancellation.Token));

        Assert.False(File.Exists(destinationPath));
        Assert.Empty(_directory.GetFiles());
    }

    private string FilePath(string name) =>
        Path.Combine(_directory.FullName, name);

    private static async Task<byte[]> CreateContainerAsync(byte[] key)
    {
        using var source = new MemoryStream(new byte[] { 1, 2, 3, 4, 5 });
        using var encrypted = new MemoryStream();

        await CipherContext.EncryptAsync(
            source, encrypted, new CipherOptions(), key);

        return encrypted.ToArray();
    }

    private static HttpResponseMessage ContainerResponse(byte[] container)
    {
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new ByteArrayContent(container)
            {
                Headers =
                {
                    ContentType = new MediaTypeHeaderValue("application/octet-stream")
                }
            }
        };
    }

    private static HttpResponseMessage JsonResponse<T>(
        HttpStatusCode status, T value)
    {
        return new HttpResponseMessage(status)
        {
            Content = JsonContent.Create(value)
        };
    }

    private static HttpClient CreateHttpClient(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
    {
        return new HttpClient(new StubHttpMessageHandler(send))
        {
            BaseAddress = new Uri("https://localhost:7281"),
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    private static HttpClient CreateNoRequestClient() =>
        CreateHttpClient((_, _) =>
            throw new InvalidOperationException("Unexpected HTTP request."));

    public void Dispose()
    {
        _directory.Delete(recursive: true);
    }

    private sealed class StubHttpMessageHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal(Token, request.Headers.Authorization?.Parameter);

            return send(request, cancellationToken);
        }
    }
}