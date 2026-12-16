using System.Security.Cryptography;

namespace Server.Authentication;

public sealed class Pbkdf2PasswordHasher : IPasswordHasher
{
    private const int SaltSize = 16;
    private const int HashSize = 32;
    private const int Iterations = 600_000;

    public PasswordHashResult Hash(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);

        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            HashSize);

        return new PasswordHashResult(hash, salt, Iterations);
    }

    public bool Verify(
        string password,
        byte[] hash,
        byte[] salt,
        int iterations)
    {
        if (string.IsNullOrEmpty(password))
            return false;

        if (hash is null || hash.Length != HashSize)
            return false;

        if (salt is null || salt.Length != SaltSize)
            return false;

        if (iterations <= 0)
            return false;

        byte[] computedHash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            HashSize);

        return CryptographicOperations.FixedTimeEquals(
            hash, computedHash);
    }
}