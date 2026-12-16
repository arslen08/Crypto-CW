namespace Server.Authentication;

public sealed class SessionTokenResult
{
    public string Token { get; }

    public byte[] TokenHash { get; }

    public SessionTokenResult(string token, byte[] tokenHash)
    {
        Token = token;
        TokenHash = tokenHash;
    }
}