using System.Security.Cryptography;
using System.Text;

namespace Server.Authentication;

public sealed class SessionTokenService : ISessionTokenService
{
    private const int TokenSize = 32;
    private const int TokenLength = TokenSize * 2;

    public SessionTokenResult Generate()
    {
        byte[] randomBytes = RandomNumberGenerator.GetBytes(TokenSize);

        string token = Convert.ToHexString(randomBytes);

        byte[] hash = ComputeHash(token);

        return new SessionTokenResult(token, hash);
    }

    public bool TryHash(string? token, out byte[] hash)
    {
        hash = Array.Empty<byte>();

        if (token is null || token.Length != TokenLength)
            return false;

        foreach (char character in token)
        {
            if (!char.IsAsciiHexDigitUpper(character))
                return false;
        }

        hash = ComputeHash(token);

        return true;
    }

    private static byte[] ComputeHash(string token)
    {
        return SHA256.HashData(Encoding.ASCII.GetBytes(token));
    }
}