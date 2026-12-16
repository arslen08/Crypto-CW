using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Shared.Authentication;
using Shared.Common;

namespace Client.Api;

public sealed class ApiClient
{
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
        using HttpResponseMessage response = await _httpClient.PostAsJsonAsync(
            "api/auth/register",
            new CredentialsRequest { Login = login, Password = password },
            cancellationToken);

        await EnsureSuccessAsync(response, cancellationToken);
    }

    public async Task<LoginResponse> LoginAsync(
        string login,
        string password,
        CancellationToken cancellationToken = default)
    {
        using HttpResponseMessage response = await _httpClient.PostAsJsonAsync(
            "api/auth/login",
            new CredentialsRequest { Login = login, Password = password },
            cancellationToken);

        await EnsureSuccessAsync(response, cancellationToken);

        try
        {
            return await response.Content.ReadFromJsonAsync<LoginResponse>(
                cancellationToken: cancellationToken)
                ?? throw new InvalidDataException("Сервер вернул пустой ответ.");
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException(
                "Некорректный ответ сервера при авторизации.", exception);
        }
        catch (NotSupportedException exception)
        {
            throw new InvalidDataException(
                "Неподдерживаемый формат ответа сервера.", exception);
        }
    }

    public async Task LogoutAsync(
        string token,
        CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Post, "api/auth/logout");

        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token);

        using HttpResponseMessage response = await _httpClient.SendAsync(
            request, cancellationToken);

        await EnsureSuccessAsync(response, cancellationToken);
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
                HttpStatusCode.Conflict => "Конфликт данных.",
                HttpStatusCode.TooManyRequests =>
                    "Слишком много запросов. Повторите попытку позже.",
                _ => "Сервер не смог обработать запрос."
            };
        }

        throw new ApiException(response.StatusCode, message);
    }
}