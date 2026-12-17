using Cryptography.Common;
using RandomNumberGenerator = System.Security.Cryptography.RandomNumberGenerator;
using CryptographicOperations = System.Security.Cryptography.CryptographicOperations;

namespace Client.UI;

public static class ConsoleInput
{
    private const int MaxPasswordLength = 24;
    private const int MaxHexKeyLength = 64;

    public static async Task<string?> ReadLineAsync(
        string prompt,
        CancellationToken cancellationToken = default)
    {
        Console.Write(prompt);
        return await Console.In.ReadLineAsync(cancellationToken);
    }

    public static async Task<string?> ReadPathAsync(
        string prompt,
        CancellationToken cancellationToken = default)
    {
        string? value = await ReadLineAsync(prompt, cancellationToken);

        if (string.IsNullOrWhiteSpace(value))
            return null;

        string path = value.Trim();

        if (path.Length >= 2 && path[0] == '"' && path[^1] == '"')
            path = path[1..^1];

        return string.IsNullOrWhiteSpace(path) ? null : path;
    }

    public static async Task<string?> ReadLoginAsync(
        CancellationToken cancellationToken = default)
    {
        string? login = await ReadLineAsync(
            "Логин: ", cancellationToken);

        if (login is null)
            return null;

        if (string.IsNullOrWhiteSpace(login))
        {
            Console.WriteLine("Логин не может быть пустым.");
            return null;
        }

        return login.Trim();
    }

    public static async Task<string?> ReadPasswordAsync(
        CancellationToken cancellationToken = default)
    {
        char[] buffer = new char[MaxPasswordLength];

        try
        {
            int? length = await ReadSecretAsync(
                "Пароль (ввод скрыт, Esc — отмена): ",
                buffer, cancellationToken);

            if (length is null)
                return null;

            if (length < 0)
            {
                Console.WriteLine("Пароль должен содержать не более 24 символов.");
                return null;
            }

            return new string(buffer, 0, length.Value);
        }
        finally
        {
            Array.Clear(buffer);
        }
    }

    public static async Task<int?> ReadChoiceAsync(
        string prompt,
        int maxChoice,
        CancellationToken cancellationToken = default)
    {
        while (true)
        {
            string? input = await ReadLineAsync(prompt, cancellationToken);

            if (input is null || string.IsNullOrWhiteSpace(input))
                return null;

            if (int.TryParse(input, out int choice))
            {
                if (choice == 0)
                    return null;

                if (choice >= 1 && choice <= maxChoice)
                    return choice;
            }

            Console.WriteLine("Введите номер из списка или 0 для отмены.");
        }
    }

    public static async Task<CipherOptions?> ReadCipherOptionsAsync(
        CancellationToken cancellationToken = default)
    {
        CipherAlgorithm? algorithm = await ReadSelectionAsync(
            "Алгоритм шифрования:",
            Enum.GetValues<CipherAlgorithm>(),
            cancellationToken);

        if (algorithm is null)
            return null;

        CipherMode? mode = await ReadSelectionAsync(
            "Режим шифрования:",
            Enum.GetValues<CipherMode>(),
            cancellationToken);

        if (mode is null)
            return null;

        PaddingMode[] allowedPaddings = Enum.GetValues<PaddingMode>()
            .Where(padding => SupportsPadding(
                algorithm.Value, mode.Value, padding))
            .ToArray();

        PaddingMode? selectedPadding;

        if (allowedPaddings.Length == 1)
        {
            selectedPadding = allowedPaddings[0];
            Console.WriteLine($"Набивка: {selectedPadding}");
        }
        else
        {
            selectedPadding = await ReadSelectionAsync(
                "Способ набивки:", allowedPaddings, cancellationToken);
        }

        if (selectedPadding is null)
            return null;

        int? keySize = await ReadSelectionAsync(
            "Размер ключа (бит):",
            new[] { 128, 192, 256 },
            cancellationToken);

        if (keySize is null)
            return null;

        var options = new CipherOptions
        {
            Algorithm = algorithm.Value,
            Mode = mode.Value,
            Padding = selectedPadding.Value,
            KeySize = keySize.Value
        };

        options.Validate();
        return options;
    }

    public static async Task<byte[]?> ReadUploadKeyAsync(
        int keySize,
        CancellationToken cancellationToken = default)
    {
        Console.WriteLine("Способ получения ключа:");
        Console.WriteLine("1. Ввести ключ вручную");
        Console.WriteLine("2. Сгенерировать случайный ключ");
        Console.WriteLine("0. Отмена");

        int? choice = await ReadChoiceAsync(
            "Выберите вариант: ", 2, cancellationToken);

        if (choice is null)
            return null;

        if (choice == 1)
            return await ReadKeyAsync(keySize, cancellationToken);

        if (Console.IsOutputRedirected)
        {
            Console.WriteLine(
                "Генерация ключа доступна только в интерактивной консоли.");
            return null;
        }

        cancellationToken.ThrowIfCancellationRequested();

        byte[] key = RandomNumberGenerator.GetBytes(keySize / 8);
        bool confirmed = false;

        try
        {
            Console.WriteLine("Сгенерированный ключ в HEX:");
            Console.WriteLine(Convert.ToHexString(key));
            Console.WriteLine(
                "Сохраните ключ в безопасном месте. Без него восстановить файл не получится.");
            Console.WriteLine(
                "Ключ виден в консоли. Не сохраняйте его в журналах и не передавайте посторонним.");

            string? confirmation = await ReadLineAsync(
                "Ключ сохранён? (да/нет): ", cancellationToken);

            confirmed =
                string.Equals(confirmation?.Trim(), "да", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(confirmation?.Trim(), "y", StringComparison.OrdinalIgnoreCase);

            if (!confirmed)
                Console.WriteLine("Загрузка отменена.");

            return confirmed ? key : null;
        }
        finally
        {
            if (!confirmed)
                CryptographicOperations.ZeroMemory(key);
        }
    }

    public static async Task<byte[]?> ReadKeyAsync(
        int? keySize,
        CancellationToken cancellationToken = default)
    {
        string expectedLength = keySize is int bits
            ? (bits / 4).ToString()
            : "32, 48 или 64";

        char[] buffer = new char[MaxHexKeyLength];

        try
        {
            while (true)
            {
                Array.Clear(buffer);

                int? length = await ReadSecretAsync(
                    $"HEX-ключ ({expectedLength} символов, ввод скрыт, Esc — отмена): ",
                    buffer, cancellationToken);

                if (length is null || length == 0)
                    return null;

                bool validLength = keySize is int expectedBits
                    ? length == expectedBits / 4
                    : length is 32 or 48 or 64;

                if (!validLength)
                {
                    Console.WriteLine(
                        $"Введите ровно {expectedLength} шестнадцатеричных символов.");
                    continue;
                }

                try
                {
                    return Convert.FromHexString(
                        buffer.AsSpan(0, length.Value));
                }
                catch (FormatException)
                {
                    Console.WriteLine("Ключ должен состоять из символов 0–9 и A–F.");
                }
            }
        }
        finally
        {
            Array.Clear(buffer);
        }
    }

    private static bool SupportsPadding(
        CipherAlgorithm algorithm,
        CipherMode mode,
        PaddingMode padding)
    {
        try
        {
            new CipherOptions
            {
                Algorithm = algorithm,
                Mode = mode,
                Padding = padding
            }.Validate();

            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static async Task<T?> ReadSelectionAsync<T>(
        string heading,
        T[] options,
        CancellationToken cancellationToken)
        where T : struct
    {
        if (options.Length == 0)
            throw new InvalidOperationException("Нет допустимых вариантов.");

        Console.WriteLine(heading);

        for (int i = 0; i < options.Length; i++)
            Console.WriteLine($"{i + 1}. {options[i]}");

        Console.WriteLine("0. Отмена");

        int? choice = await ReadChoiceAsync(
            "Выберите вариант: ", options.Length, cancellationToken);

        return choice is int selected
            ? options[selected - 1]
            : null;
    }

    private static async Task<int?> ReadSecretAsync(
        string prompt,
        char[] buffer,
        CancellationToken cancellationToken)
    {
        Console.Write(prompt);

        if (Console.IsInputRedirected)
        {
            string? line = await Console.In.ReadLineAsync(cancellationToken);
            Console.WriteLine();

            if (line is null)
                return null;

            if (line.Length > buffer.Length)
                return -1;

            line.AsSpan().CopyTo(buffer);
            return line.Length;
        }

        int length = 0;
        int overflow = 0;

        try
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (!Console.KeyAvailable)
                {
                    await Task.Delay(30, cancellationToken);
                    continue;
                }

                ConsoleKeyInfo key = Console.ReadKey(intercept: true);

                if (key.Key == ConsoleKey.Enter)
                    return overflow == 0 ? length : -1;

                if (key.Key == ConsoleKey.Escape)
                    return null;

                if (key.Key == ConsoleKey.Backspace)
                {
                    if (overflow > 0)
                        overflow--;
                    else if (length > 0)
                        buffer[--length] = '\0';

                    continue;
                }

                if (char.IsControl(key.KeyChar))
                    continue;

                if (length < buffer.Length)
                    buffer[length++] = key.KeyChar;
                else
                    overflow++;
            }
        }
        finally
        {
            Console.WriteLine();
        }
    }
}