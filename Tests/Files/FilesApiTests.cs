using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Shared.Authentication;
using Shared.Files;
using Tests.Infrastructure;

namespace Tests.Files;

public class FilesApiTests : IDisposable
{
    private const string Password = "TestPassword123";

    private static readonly byte[] Content = [1, 2, 3, 4, 5];

    private readonly TestWebApplicationFactory _factory;
    private readonly HttpClient _client;

    public FilesApiTests()
    {
        _factory = new TestWebApplicationFactory();

        _factory.InitializeDatabase();

        _client = _factory.CreateClient(
            new WebApplicationFactoryClientOptions
            {
                BaseAddress = new Uri("https://localhost"),
                AllowAutoRedirect = false
            });
    }

    private async Task<string> SignInAsync(string login = "alice")
    {
        _client.DefaultRequestHeaders.Authorization = null;

        var credentials = new CredentialsRequest
        {
            Login = login,
            Password = Password
        };

        using var registration = await _client.PostAsJsonAsync(
            "/api/auth/register", credentials);

        Assert.Equal(
            HttpStatusCode.Created,
            registration.StatusCode);

        using var response = await _client.PostAsJsonAsync(
            "/api/auth/login", credentials);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var result = await response.Content
            .ReadFromJsonAsync<LoginResponse>();

        Assert.NotNull(result);

        SetToken(result.Token);

        return result.Token;
    }

    private void SetToken(string token)
    {
        _client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", token);
    }

    private async Task<FileMetadata> UploadAsync(
        string fileName = "document.pdf",
        string virtualPath = "/")
    {
        using var content = new ByteArrayContent(Content);

        content.Headers.ContentType =
            new MediaTypeHeaderValue("application/octet-stream");

        string url =
            $"/api/files?fileName={Uri.EscapeDataString(fileName)}" +
            $"&virtualPath={Uri.EscapeDataString(virtualPath)}";

        using var response = await _client.PostAsync(url, content);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);

        var result = await response.Content
            .ReadFromJsonAsync<FileMetadata>();

        Assert.NotNull(result);

        return result;
    }

    [Theory]
    [InlineData("GET", "/api/files")]
    [InlineData("POST", "/api/files?fileName=test.txt")]
    [InlineData("GET", "/api/files/00000000-0000-0000-0000-000000000001")]
    [InlineData("DELETE", "/api/files/00000000-0000-0000-0000-000000000001")]
    public async Task Request_WithoutToken_ShouldReturn401(
        string method, string url)
    {
        using var request = new HttpRequestMessage(
            new HttpMethod(method), url);

        if (method == "POST")
        {
            request.Content = new ByteArrayContent(Content);

            request.Content.Headers.ContentType =
                new MediaTypeHeaderValue(
                    "application/octet-stream");
        }

        using var response = await _client.SendAsync(request);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            response.StatusCode);
    }

    [Fact]
    public async Task Upload_ValidFile_ShouldReturn201()
    {
        await SignInAsync();

        var result = await UploadAsync(
            "document.pdf", "/Documents");

        Assert.NotEqual(Guid.Empty, result.Id);
        Assert.Equal("document.pdf", result.FileName);
        Assert.Equal("/Documents", result.VirtualPath);
        Assert.Equal(Content.LongLength, result.Size);
    }

    [Fact]
    public async Task GetFiles_ShouldReturnOnlyOwnersFiles()
    {
        string firstToken = await SignInAsync("alice");

        var firstFile = await UploadAsync("alice.pdf");

        await SignInAsync("bob");

        await UploadAsync("bob.pdf");

        SetToken(firstToken);

        var files = await _client.GetFromJsonAsync<FileMetadata[]>(
            "/api/files");

        Assert.NotNull(files);

        var result = Assert.Single(files);

        Assert.Equal(firstFile.Id, result.Id);
    }

    [Fact]
    public async Task Download_OwnFile_ShouldReturnContent()
    {
        await SignInAsync();

        var file = await UploadAsync();

        using var response = await _client.GetAsync(
            $"/api/files/{file.Id}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        byte[] content = await response.Content
            .ReadAsByteArrayAsync();

        Assert.Equal(Content, content);
    }

    [Fact]
    public async Task Download_ForeignFile_ShouldReturn404()
    {
        await SignInAsync("alice");

        var file = await UploadAsync();

        await SignInAsync("bob");

        using var response = await _client.GetAsync(
            $"/api/files/{file.Id}");

        Assert.Equal(
            HttpStatusCode.NotFound,
            response.StatusCode);
    }

    [Fact]
    public async Task Delete_ForeignFile_ShouldReturn404()
    {
        string ownerToken = await SignInAsync("alice");

        var file = await UploadAsync();

        await SignInAsync("bob");

        using var response = await _client.DeleteAsync(
            $"/api/files/{file.Id}");

        Assert.Equal(
            HttpStatusCode.NotFound,
            response.StatusCode);

        SetToken(ownerToken);

        using var download = await _client.GetAsync(
            $"/api/files/{file.Id}");

        Assert.Equal(HttpStatusCode.OK, download.StatusCode);
    }

    [Fact]
    public async Task Delete_OwnFile_ShouldReturn204()
    {
        await SignInAsync();

        var file = await UploadAsync();

        using var response = await _client.DeleteAsync(
            $"/api/files/{file.Id}");

        Assert.Equal(
            HttpStatusCode.NoContent,
            response.StatusCode);

        using var download = await _client.GetAsync(
            $"/api/files/{file.Id}");

        Assert.Equal(
            HttpStatusCode.NotFound,
            download.StatusCode);

        var files = await _client.GetFromJsonAsync<FileMetadata[]>(
            "/api/files");

        Assert.NotNull(files);
        Assert.Empty(files);
    }

    [Fact]
    public async Task Upload_InvalidFileName_ShouldReturn400()
    {
        await SignInAsync();

        using var content = new ByteArrayContent(Content);

        content.Headers.ContentType =
            new MediaTypeHeaderValue("application/octet-stream");

        string fileName = Uri.EscapeDataString("../secret.txt");

        using var response = await _client.PostAsync(
            $"/api/files?fileName={fileName}",
            content);

        Assert.Equal(
            HttpStatusCode.BadRequest,
            response.StatusCode);
    }

    [Fact]
    public async Task Upload_EmptyFile_ShouldReturn400()
    {
        await SignInAsync();

        using var content = new ByteArrayContent(
            Array.Empty<byte>());

        content.Headers.ContentType =
            new MediaTypeHeaderValue("application/octet-stream");

        using var response = await _client.PostAsync(
            "/api/files?fileName=empty.enc",
            content);

        Assert.Equal(
            HttpStatusCode.BadRequest,
            response.StatusCode);
    }

    [Fact]
    public async Task Upload_UnsupportedContentType_ShouldReturn415()
    {
        await SignInAsync();

        using var content = new StringContent("test");

        using var response = await _client.PostAsync(
            "/api/files?fileName=test.txt",
            content);

        Assert.Equal(
            HttpStatusCode.UnsupportedMediaType,
            response.StatusCode);
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
    }
}