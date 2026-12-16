namespace Server.Authentication;

public sealed class LoginResult
{
    public string Token { get; }

    public DateTime ExpiresAt { get; }

    public LoginResult(string token, DateTime expiresAt)
    {
        Token = token;
        ExpiresAt = expiresAt;
    }
}