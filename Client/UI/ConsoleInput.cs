using System.Text;

namespace Client.UI;

public static class ConsoleInput
{
    public static string? ReadLogin()
    {
        Console.Write("Логин: ");
        string? login = Console.ReadLine();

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
        Console.Write("Пароль (ввод скрыт, Esc — отмена): ");

        if (Console.IsInputRedirected)
            return await Console.In.ReadLineAsync(cancellationToken);

        var password = new StringBuilder();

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
                    return password.ToString();

                if (key.Key == ConsoleKey.Escape)
                    return null;

                if (key.Key == ConsoleKey.Backspace)
                {
                    if (password.Length > 0)
                        password.Length--;

                    continue;
                }

                if (!char.IsControl(key.KeyChar))
                    password.Append(key.KeyChar);
            }
        }
        finally
        {
            password.Clear();
            Console.WriteLine();
        }
    }
}