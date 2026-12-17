using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using global::Client.Api;
using Shared.Common;
using Shared.Files;

namespace Tests.Client;

public sealed class ApiClientTests
{
    private const string Token = "test-session-token";

    private static readonly FileMetadata Metadata = new(
        Guid.Parse("1542a890-00bb-4a2d-b3c1-3db7c4043d00"),
        "report.pdf",
        "/documents",
        5,
        new DateTime(2026, 12, 16, 12, 0, 0, DateTimeKind.Utc));

    [Fact]
    public async Task GetFilesAsync_ReturnsMetadata()
    {
        using HttpClient http = CreateHttpClient((request, _) =>
        {
            AssertRequest(request, HttpMethod.Get, "/api/files");

            return Task.FromResult(JsonResponse(
                HttpStatusCode.OK, new[] { Metadata }));
        });

        var api = new ApiClient(http);

        var files = await api.GetFilesAsync(Token);

        Assert.Equal(Metadata, Assert.Single(files));
    }

    [Fact]
    public async Task UploadFileAsync_SendsStreamAndEncodedQuery()
    {
        byte[] ciphertext = [1, 2, 3, 4, 5];
        const string fileName = "report & notes.pdf";
        const string virtualPath = "/my documents";

        using HttpClient http = CreateHttpClient(async (request, cancellationToken) =>
        {
            AssertRequest(request, HttpMethod.Post, "/api/files");

            string expectedQuery = $"?fileName={Uri.EscapeDataString(fileName)}" +
                                   $"&virtualPath={Uri.EscapeDataString(virtualPath)}";

            Assert.Equal(expectedQuery, request.RequestUri!.Query);

            var content = Assert.IsType<StreamContent>(request.Content);
            Assert.Equal("application/octet-stream", content.Headers.ContentType?.MediaType);

            byte[] uploaded = await content.ReadAsByteArrayAsync(cancellationToken);
            Assert.Equal(ciphertext, uploaded);

            return JsonResponse(HttpStatusCode.Created, Metadata);
        });

        var api = new ApiClient(http);

        using var source = new MemoryStream(ciphertext);

        FileMetadata result = await api.UploadFileAsync(
            Token, fileName, virtualPath, source);

        Assert.Equal(Metadata, result);
    }

    [Fact]
    public async Task UploadFileAsync_OmitsMissingVirtualPath()
    {
        using HttpClient http = CreateHttpClient((request, _) =>
        {
            AssertRequest(request, HttpMethod.Post, "/api/files");
            Assert.Equal("?fileName=report.pdf", request.RequestUri!.Query);

            return Task.FromResult(JsonResponse(
                HttpStatusCode.Created, Metadata with { VirtualPath = "/" }));
        });

        var api = new ApiClient(http);
        using var source = new MemoryStream([1, 2, 3, 4, 5]);

        FileMetadata result = await api.UploadFileAsync(
            Token, "report.pdf", null, source);

        Assert.Equal("/", result.VirtualPath);
    }

    [Fact]
    public async Task DownloadFileAsync_WritesToDestination()
    {
        byte[] ciphertext = [9, 8, 7, 6, 5];

        using HttpClient http = CreateHttpClient((request, _) =>
        {
            AssertRequest(request, HttpMethod.Get, $"/api/files/{Metadata.Id:D}");

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(ciphertext)
                {
                    Headers =
                    {
                        ContentType = new MediaTypeHeaderValue("application/octet-stream")
                    }
                }
            });
        });

        var api = new ApiClient(http);
        using var destination = new MemoryStream();

        await api.DownloadFileAsync(Token, Metadata.Id, destination);

        Assert.True(destination.CanWrite);
        Assert.Equal(ciphertext, destination.ToArray());
    }

    [Fact]
    public async Task DownloadFileAsync_DoesNotWriteErrorResponse()
    {
        using HttpClient http = CreateHttpClient((request, _) =>
        {
            AssertRequest(request, HttpMethod.Get, $"/api/files/{Metadata.Id:D}");

            return Task.FromResult(JsonResponse(
                HttpStatusCode.NotFound, new ErrorResponse("File not found.")));
        });

        var api = new ApiClient(http);
        using var destination = new MemoryStream();

        ApiException error = await Assert.ThrowsAsync<ApiException>(
            () => api.DownloadFileAsync(Token, Metadata.Id, destination));

        Assert.Equal(HttpStatusCode.NotFound, error.StatusCode);
        Assert.Equal("File not found.", error.Message);
        Assert.Equal(0L, destination.Length);
    }

    [Fact]
    public async Task DeleteFileAsync_UsesDeleteMethod()
    {
        using HttpClient http = CreateHttpClient((request, _) =>
        {
            AssertRequest(request, HttpMethod.Delete, $"/api/files/{Metadata.Id:D}");

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NoContent));
        });

        var api = new ApiClient(http);

        await api.DeleteFileAsync(Token, Metadata.Id);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.RequestEntityTooLarge)]
    [InlineData(HttpStatusCode.UnsupportedMediaType)]
    public async Task UploadFileAsync_HandlesEmptyErrorResponse(HttpStatusCode status)
    {
        using HttpClient http = CreateHttpClient((request, _) =>
        {
            AssertRequest(request, HttpMethod.Post, "/api/files");

            return Task.FromResult(new HttpResponseMessage(status));
        });

        var api = new ApiClient(http);
        using var source = new MemoryStream([1, 2, 3]);

        ApiException error = await Assert.ThrowsAsync<ApiException>(
            () => api.UploadFileAsync(Token, "report.pdf", "/", source));

        Assert.Equal(status, error.StatusCode);
        Assert.False(string.IsNullOrWhiteSpace(error.Message));
    }

    [Fact]
    public async Task GetFilesAsync_PropagatesCancellation()
    {
        using HttpClient http = CreateHttpClient(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);

            throw new InvalidOperationException();
        });

        var api = new ApiClient(http);
        using var cancellation = new CancellationTokenSource();

        cancellation.CancelAfter(TimeSpan.FromMilliseconds(50));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => api.GetFilesAsync(Token, cancellation.Token));
    }

    private static HttpResponseMessage JsonResponse<T>(
        HttpStatusCode status, T value)
    {
        return new HttpResponseMessage(status)
        {
            Content = JsonContent.Create(value)
        };
    }

    private static void AssertRequest(
        HttpRequestMessage request, HttpMethod method, string path)
    {
        Assert.Equal(method, request.Method);
        Assert.Equal(path, request.RequestUri!.AbsolutePath);
        Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
        Assert.Equal(Token, request.Headers.Authorization?.Parameter);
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

    private sealed class StubHttpMessageHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return send(request, cancellationToken);
        }
    }
}