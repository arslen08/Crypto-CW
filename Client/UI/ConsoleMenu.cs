using System.Net;
using Client.Api;
using Client.Authentication;
using Shared.Authentication;

namespace Client.UI;

public sealed class ConsoleMenu
{
    private readonly ApiClient _api;
    private readonly ClientSession _session;

    public ConsoleMenu(ApiClient api, ClientSession session)
    {
        _api = api;
        _session = session;
    }

    public async Task RunAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                ClearExpiredSession();
                PrintMenu();
                string? choice = await Console.In.ReadLineAsync(
                    cancellationToken);

                if (choice is null || choice.Trim() == "0")
                    break;

                if (ClearExpiredSession())
                    continue;

                try
                {
                    await HandleChoiceAsync(
                        choice.Trim(), cancellationToken);
                }
                catch (ApiException exception)
                {
                    Console.WriteLine(
                        $"Ошибка API ({(int)exception.StatusCode}): {exception.Message}");
                }
                catch (HttpRequestException)
                {
                    Console.WriteLine(
                        "Не удалось связаться с сервером. Проверьте адрес и соединение.");
                }
                catch (InvalidDataException exception)
                {
                    Console.WriteLine(exception.Message);
                }
                catch (OperationCanceledException)
                    when (!cancellationToken.IsCancellationRequested)
                {
                    Console.WriteLine("Превышено время ожидания ответа сервера.");
                }

                Console.WriteLine();
            }
        }
        finally
        {
            if (_session.Token is not null)
            {
                using var timeout = new CancellationTokenSource(
                    TimeSpan.FromSeconds(5));

                await LogoutAsync(timeout.Token);
            }
        }
    }

    private bool ClearExpiredSession()
    {
        if (_session.Token is null || _session.IsAuthenticated)
            return false;

        _session.Clear();
        Console.WriteLine("Срок действия сессии истёк. Войдите снова.");
        return true;
    }

    private void PrintMenu()
    {
        Console.WriteLine("========== CRYPTO-CW ==========");

        if (_session.Token is not null)
        {
            Console.WriteLine($"Пользователь: {_session.Login}");
            Console.WriteLine("1. Выйти из аккаунта");
        }
        else
        {
            Console.WriteLine("1. Регистрация");
            Console.WriteLine("2. Вход в аккаунт");
        }

        Console.WriteLine("0. Выход из приложения");
        Console.Write("Выберите действие: ");
    }

    private async Task HandleChoiceAsync(
        string choice,
        CancellationToken cancellationToken)
    {
        if (_session.Token is not null)
        {
            if (choice == "1")
                await LogoutAsync(cancellationToken);
            else
                Console.WriteLine("Неизвестный пункт меню.");

            return;
        }

        switch (choice)
        {
            case "1":
                await RegisterAsync(cancellationToken);
                break;
            case "2":
                await LoginAsync(cancellationToken);
                break;
            default:
                Console.WriteLine("Неизвестный пункт меню.");
                break;
        }
    }

    private async Task RegisterAsync(CancellationToken cancellationToken)
    {
        string? login = ConsoleInput.ReadLogin();

        if (login is null)
            return;

        Console.WriteLine("Пароль должен содержать от 8 до 24 символов.");
        string? password = await ConsoleInput.ReadPasswordAsync(cancellationToken);

        if (password is null)
            return;

        if (password.Length == 0)
        {
            Console.WriteLine("Пароль не может быть пустым.");
            return;
        }

        await _api.RegisterAsync(login, password, cancellationToken);
        Console.WriteLine("Регистрация прошла успешно. Теперь войдите в аккаунт.");
    }

    private async Task LoginAsync(CancellationToken cancellationToken)
    {
        string? login = ConsoleInput.ReadLogin();

        if (login is null)
            return;

        string? password = await ConsoleInput.ReadPasswordAsync(cancellationToken);

        if (password is null)
            return;

        if (password.Length == 0)
        {
            Console.WriteLine("Пароль не может быть пустым.");
            return;
        }

        LoginResponse response = await _api.LoginAsync(
            login, password, cancellationToken);

        _session.Start(login, response);
        Console.WriteLine("Вы успешно вошли в аккаунт.");
    }

    private async Task LogoutAsync(CancellationToken cancellationToken)
    {
        string? token = _session.Token;

        if (token is null)
            return;

        try
        {
            await _api.LogoutAsync(token, cancellationToken);
            Console.WriteLine("Вы вышли из аккаунта.");
        }
        catch (ApiException exception)
            when (exception.StatusCode == HttpStatusCode.Unauthorized)
        {
            Console.WriteLine("Сессия уже недействительна.");
        }
        catch (Exception exception) when (
            exception is HttpRequestException or ApiException or OperationCanceledException)
        {
            Console.WriteLine(
                "Локальная сессия завершена. Сервер не подтвердил выход.");
        }
        finally
        {
            _session.Clear();
        }
    }
}