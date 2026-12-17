using System.Net;
using System.Security.Cryptography;
using Client.Api;
using Client.Authentication;
using Client.Services;
using Cryptography.Common;
using Shared.Authentication;
using Shared.Files;

namespace Client.UI;

public sealed class ConsoleMenu
{
    private readonly ApiClient _api;
    private readonly ClientSession _session;
    private readonly FileTransferService _fileTransfer;

    public ConsoleMenu(
        ApiClient api,
        ClientSession session,
        FileTransferService fileTransfer)
    {
        _api = api;
        _session = session;
        _fileTransfer = fileTransfer;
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

                string? choice = await ConsoleInput.ReadLineAsync(
                    "Выберите действие: ", cancellationToken);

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
                    if (exception.StatusCode == HttpStatusCode.Unauthorized &&
                        _session.Token is not null)
                    {
                        _session.Clear();
                        Console.WriteLine(
                            "Сессия недействительна. Войдите в аккаунт снова.");
                    }
                    else
                    {
                        Console.WriteLine(
                            $"Ошибка API ({(int)exception.StatusCode}): {exception.Message}");
                    }
                }
                catch (HttpRequestException)
                {
                    Console.WriteLine(
                        "Не удалось связаться с сервером. Проверьте адрес и соединение.");
                }
                catch (CryptographicException)
                {
                    Console.WriteLine(
                        "Неверный ключ или нарушена целостность контейнера.");
                }
                catch (InvalidDataException exception)
                {
                    Console.WriteLine($"Некорректные данные: {exception.Message}");
                }
                catch (UnauthorizedAccessException exception)
                {
                    Console.WriteLine($"Нет доступа к файлу: {exception.Message}");
                }
                catch (IOException exception)
                {
                    Console.WriteLine($"Ошибка работы с файлом: {exception.Message}");
                }
                catch (ArgumentException exception)
                {
                    Console.WriteLine($"Некорректные параметры: {exception.Message}");
                }
                catch (NotSupportedException exception)
                {
                    Console.WriteLine($"Операция не поддерживается: {exception.Message}");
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
            Console.WriteLine("1. Просмотреть список файлов");
            Console.WriteLine("2. Загрузить файл");
            Console.WriteLine("3. Скачать и расшифровать файл");
            Console.WriteLine("4. Удалить файл");
            Console.WriteLine("5. Выйти из аккаунта");
        }
        else
        {
            Console.WriteLine("1. Регистрация");
            Console.WriteLine("2. Вход в аккаунт");
        }

        Console.WriteLine("0. Выход из приложения");
    }

    private async Task HandleChoiceAsync(
        string choice,
        CancellationToken cancellationToken)
    {
        if (_session.Token is string token)
        {
            switch (choice)
            {
                case "1":
                    await ListFilesAsync(token, cancellationToken);
                    break;
                case "2":
                    await UploadAsync(token, cancellationToken);
                    break;
                case "3":
                    await DownloadAsync(token, cancellationToken);
                    break;
                case "4":
                    await DeleteAsync(token, cancellationToken);
                    break;
                case "5":
                    await LogoutAsync(cancellationToken);
                    break;
                default:
                    Console.WriteLine("Неизвестный пункт меню.");
                    break;
            }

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
        string? login = await ConsoleInput.ReadLoginAsync(cancellationToken);

        if (login is null)
            return;

        Console.WriteLine("Пароль должен содержать от 8 до 24 символов.");
        string? password = await ConsoleInput.ReadPasswordAsync(cancellationToken);

        if (password is null)
            return;

        if (password.Length < 8)
        {
            Console.WriteLine("Пароль должен содержать не менее 8 символов.");
            return;
        }

        await _api.RegisterAsync(login, password, cancellationToken);
        Console.WriteLine("Регистрация прошла успешно. Теперь войдите в аккаунт.");
    }

    private async Task LoginAsync(CancellationToken cancellationToken)
    {
        string? login = await ConsoleInput.ReadLoginAsync(cancellationToken);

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

    private async Task ListFilesAsync(
        string token,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<FileMetadata> files = await _api.GetFilesAsync(
            token, cancellationToken);

        PrintFiles(files);
    }

    private async Task UploadAsync(
        string token,
        CancellationToken cancellationToken)
    {
        string? sourcePath = await ConsoleInput.ReadPathAsync(
            "Путь к исходному файлу (Enter — отмена): ",
            cancellationToken);

        if (string.IsNullOrWhiteSpace(sourcePath))
            return;

        if (!File.Exists(sourcePath))
        {
            Console.WriteLine("Исходный файл не найден.");
            return;
        }

        string? virtualPath = await ConsoleInput.ReadLineAsync(
            "Виртуальный каталог на сервере (начинается с /, Enter — корень): ",
            cancellationToken);

        if (virtualPath is null)
            return;

        virtualPath = string.IsNullOrWhiteSpace(virtualPath)
            ? "/"
            : virtualPath.Trim();

        CipherOptions? options = await ConsoleInput.ReadCipherOptionsAsync(
            cancellationToken);

        if (options is null)
            return;

        byte[]? key = await ConsoleInput.ReadUploadKeyAsync(
            options.KeySize, cancellationToken);

        if (key is null)
            return;

        try
        {
            options.ValidateKey(key);

            Console.WriteLine("Шифрование и загрузка файла...");

            FileMetadata metadata = await _fileTransfer.UploadAsync(
                token, sourcePath, virtualPath, options, key, cancellationToken);

            Console.WriteLine($"Файл успешно загружен: {GetRemotePath(metadata)}");
            Console.WriteLine($"Размер контейнера: {metadata.Size} байт.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private async Task DownloadAsync(
        string token,
        CancellationToken cancellationToken)
    {
        FileMetadata? file = await SelectFileAsync(token, cancellationToken);

        if (file is null)
            return;

        string? destinationPath = await ConsoleInput.ReadPathAsync(
            "Путь сохранения с именем файла (Enter — отмена): ",
            cancellationToken);

        if (string.IsNullOrWhiteSpace(destinationPath))
            return;

        if (File.Exists(destinationPath) || Directory.Exists(destinationPath))
        {
            Console.WriteLine("Путь назначения уже занят. Выберите другой.");
            return;
        }

        Console.WriteLine(
            "Параметры шифрования будут получены из контейнера.");

        byte[]? key = await ConsoleInput.ReadKeyAsync(null, cancellationToken);

        if (key is null)
            return;

        try
        {
            Console.WriteLine("Скачивание и расшифрование файла...");

            await _fileTransfer.DownloadAndDecryptAsync(
                token, file.Id, destinationPath, key, cancellationToken);

            Console.WriteLine($"Файл успешно восстановлен: {Path.GetFullPath(destinationPath)}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private async Task DeleteAsync(
        string token,
        CancellationToken cancellationToken)
    {
        FileMetadata? file = await SelectFileAsync(token, cancellationToken);

        if (file is null)
            return;

        string? confirmation = await ConsoleInput.ReadLineAsync(
            $"Удалить с сервера «{GetRemotePath(file)}»? (да/нет): ",
            cancellationToken);

        if (!string.Equals(confirmation?.Trim(), "да", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(confirmation?.Trim(), "y", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("Удаление отменено.");
            return;
        }

        await _api.DeleteFileAsync(token, file.Id, cancellationToken);

        Console.WriteLine("Файл удалён с сервера.");
    }

    private async Task<FileMetadata?> SelectFileAsync(
        string token,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<FileMetadata> files = await _api.GetFilesAsync(
            token, cancellationToken);

        PrintFiles(files);

        if (files.Count == 0)
            return null;

        int? selection = await ConsoleInput.ReadChoiceAsync(
            "Номер файла (0 — отмена): ",
            files.Count, cancellationToken);

        return selection is int index
            ? files[index - 1]
            : null;
    }

    private static void PrintFiles(IReadOnlyList<FileMetadata> files)
    {
        if (files.Count == 0)
        {
            Console.WriteLine("На сервере пока нет файлов.");
            return;
        }

        Console.WriteLine();
        Console.WriteLine("Файлы на сервере (размер контейнера):");

        for (int i = 0; i < files.Count; i++)
        {
            FileMetadata file = files[i];

            Console.WriteLine($"{i + 1}. {GetRemotePath(file)}");
            Console.WriteLine(
                $"   {file.Size} байт | {file.UploadedAt.ToLocalTime():dd.MM.yyyy HH:mm:ss}");
        }

        Console.WriteLine();
    }

    private static string GetRemotePath(FileMetadata file) =>
        $"{file.VirtualPath.TrimEnd('/')}/{file.FileName}";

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