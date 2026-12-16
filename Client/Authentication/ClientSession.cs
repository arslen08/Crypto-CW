using Shared.Authentication;

namespace Client.Authentication;

public sealed class ClientSession
{
    public string? Login { get; private set; }

    public string? Token { get; private set; }

    public DateTime? ExpiresAt { get; private set; }

    public bool IsAuthenticated =>
        Token is not null &&
        ExpiresAt is DateTime expiresAt &&
        expiresAt > DateTime.UtcNow;

    public void Start(string login, LoginResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);

        DateTime expiresAt = response.ExpiresAt.Kind switch
        {
            DateTimeKind.Utc => response.ExpiresAt,
            DateTimeKind.Local => response.ExpiresAt.ToUniversalTime(),
            _ => DateTime.SpecifyKind(response.ExpiresAt, DateTimeKind.Utc)
        };

        if (string.IsNullOrWhiteSpace(response.Token) ||
            expiresAt <= DateTime.UtcNow)
        {
            throw new InvalidDataException(
                "Сервер вернул недействительную сессию.");
        }

        Login = login;
        Token = response.Token;
        ExpiresAt = expiresAt;
    }

    public void Clear()
    {
        Login = null;
        Token = null;
        ExpiresAt = null;
    }
}