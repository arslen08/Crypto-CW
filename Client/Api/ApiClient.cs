using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Shared.Authentication;
using Shared.Common;
using Shared.Files;

namespace Client.Api;

public sealed class ApiClient
{
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan TransferTimeout = TimeSpan.FromMinutes(5);

    private readonly HttpClient _httpClient;

    public ApiClient(HttpClient httpClient)
    {
        _httpClient = httpClient;
    }

    public async Task RegisterAsync(
        string login,
        string password,
        CancellationToken cancellationToken = default)
    {
        using var timeout = CreateTimeout(cancellationToken, RequestTimeout);

        using HttpResponseMessage response = await _httpClient.PostAsJsonAsync(
            "api/auth/register",
            new CredentialsRequest { Login = login, Password = password },
            timeout.Token);

        await EnsureSuccessAsync(response, timeout.Token);
    }

    public async Task<LoginResponse> LoginAsync(
        string login,
        string password,
        CancellationToken cancellationToken = default)
    {
        using var timeout = CreateTimeout(cancellationToken, RequestTimeout);

        using HttpResponseMessage response = await _httpClient.PostAsJsonAsync(
            "api/auth/login",
            new CredentialsRequest { Login = login, Password = password },
            timeout.Token);

        await EnsureSuccessAsync(response, timeout.Token);

        return await ReadJsonAsync<LoginResponse>(response, timeout.Token);
    }

    public async Task LogoutAsync(
        string token,
        CancellationToken cancellationToken = default)
    {
        using var timeout = CreateTimeout(cancellationToken, RequestTimeout);

        using var request = CreateAuthorizedRequest(
            HttpMethod.Post, "api/auth/logout", token);

        using HttpResponseMessage response = await _httpClient.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

        await EnsureSuccessAsync(response, timeout.Token);
    }

    public async Task<IReadOnlyList<FileMetadata>> GetFilesAsync(
        string token,
        CancellationToken cancellationToken = default)
    {
        using var timeout = CreateTimeout(cancellationToken, RequestTimeout);

        using var request = CreateAuthorizedRequest(
            HttpMethod.Get, "api/files", token);

        using HttpResponseMessage response = await _httpClient.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

        await EnsureSuccessAsync(response, timeout.Token);

        return await ReadJsonAsync<FileMetadata[]>(response, timeout.Token);
    }

    public async Task<FileMetadata> UploadFileAsync(
        string token,
        string fileName,
        string? virtualPath,
        Stream encryptedContent,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ArgumentNullException.ThrowIfNull(encryptedContent);

        if (!encryptedContent.CanRead)
            throw new ArgumentException("Поток недоступен для чтения.", nameof(encryptedContent));

        string uri = $"api/files?fileName={Uri.EscapeDataString(fileName)}";

        if (!string.IsNullOrEmpty(virtualPath))
            uri += $"&virtualPath={Uri.EscapeDataString(virtualPath)}";

        using var timeout = CreateTimeout(cancellationToken, TransferTimeout);

        using var request = CreateAuthorizedRequest(HttpMethod.Post, uri, token);

        request.Content = new StreamContent(encryptedContent);
        request.Content.Headers.ContentType =
            new MediaTypeHeaderValue("application/octet-stream");

        using HttpResponseMessage response = await _httpClient.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

        await EnsureSuccessAsync(response, timeout.Token);

        return await ReadJsonAsync<FileMetadata>(response, timeout.Token);
    }

    public async Task DownloadFileAsync(
        string token,
        Guid fileId,
        Stream destination,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);

        if (!destination.CanWrite)
            throw new ArgumentException("Поток недоступен для записи.", nameof(destination));

        using var timeout = CreateTimeout(cancellationToken, TransferTimeout);

        using var request = CreateAuthorizedRequest(
            HttpMethod.Get, GetFileUri(fileId), token);

        using HttpResponseMessage response = await _httpClient.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

        await EnsureSuccessAsync(response, timeout.Token);

        if (!string.Equals(
                response.Content.Headers.ContentType?.MediaType,
                "application/octet-stream",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Сервер вернул неизвестный формат файла.");
        }

        await response.Content.CopyToAsync(destination, timeout.Token);
    }

    public async Task DeleteFileAsync(
        string token,
        Guid fileId,
        CancellationToken cancellationToken = default)
    {
        using var timeout = CreateTimeout(cancellationToken, RequestTimeout);

        using var request = CreateAuthorizedRequest(
            HttpMethod.Delete, GetFileUri(fileId), token);

        using HttpResponseMessage response = await _httpClient.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

        await EnsureSuccessAsync(response, timeout.Token);
    }

    private static string GetFileUri(Guid fileId)
    {
        if (fileId == Guid.Empty)
            throw new ArgumentException("Идентификатор файла не может быть пустым.", nameof(fileId));

        return $"api/files/{fileId:D}";
    }

    private static HttpRequestMessage CreateAuthorizedRequest(
        HttpMethod method,
        string uri,
        string token)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(token);

        return new HttpRequestMessage(method, uri)
        {
            Headers =
            {
                Authorization = new AuthenticationHeaderValue("Bearer", token)
            }
        };
    }

    private static CancellationTokenSource CreateTimeout(
        CancellationToken cancellationToken,
        TimeSpan duration)
    {
        var timeout = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken);

        timeout.CancelAfter(duration);
        return timeout;
    }

    private static async Task<T> ReadJsonAsync<T>(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
        where T : class
    {
        try
        {
            return await response.Content.ReadFromJsonAsync<T>(
                cancellationToken: cancellationToken)
                ?? throw new InvalidDataException("Сервер вернул пустой ответ.");
        }
        catch (Exception exception) when (
            exception is JsonException or NotSupportedException)
        {
            throw new InvalidDataException(
                "Некорректный формат ответа сервера.", exception);
        }
    }

    private static async Task EnsureSuccessAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        if (response.IsSuccessStatusCode)
            return;

        string? message = null;

        try
        {
            ErrorResponse? error =
                await response.Content.ReadFromJsonAsync<ErrorResponse>(
                    cancellationToken: cancellationToken);

            message = error?.Message;
        }
        catch (JsonException)
        {
        }
        catch (NotSupportedException)
        {
        }

        if (string.IsNullOrWhiteSpace(message))
        {
            message = response.StatusCode switch
            {
                HttpStatusCode.BadRequest => "Некорректный запрос.",
                HttpStatusCode.Unauthorized => "Ошибка авторизации.",
                HttpStatusCode.Forbidden => "Доступ запрещён.",
                HttpStatusCode.NotFound => "Файл не найден.",
                HttpStatusCode.Conflict => "Конфликт данных.",
                HttpStatusCode.RequestEntityTooLarge =>
                    "Размер файла превышает допустимый предел.",
                HttpStatusCode.UnsupportedMediaType =>
                    "Неподдерживаемый тип содержимого.",
                HttpStatusCode.TooManyRequests =>
                    "Слишком много запросов. Повторите попытку позже.",
                _ => "Сервер не смог обработать запрос."
            };
        }

        throw new ApiException(response.StatusCode, message);
    }
}