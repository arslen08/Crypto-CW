namespace Server.Authentication;

public interface ISessionTokenService
{
    SessionTokenResult Generate();

    bool TryHash(string? token, out byte[] hash);
}