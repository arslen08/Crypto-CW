using System.Security.Cryptography;

namespace Cryptography.Common;

internal static class KeyDerivation
{
    internal const int SaltSize = 16;
    internal const int MacKeySize = 32;

    internal static byte[] GenerateSalt() =>
        RandomNumberGenerator.GetBytes(SaltSize);

    internal static (byte[] EncryptionKey, byte[] MacKey) Derive(
        ReadOnlySpan<byte> masterKey,
        ReadOnlySpan<byte> salt,
        CipherOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.ValidateKey(masterKey);

        if (salt.Length != SaltSize)
            throw new ArgumentException("Некорректный размер соли.", nameof(salt));

        byte[] encryptionKey = new byte[options.KeySize / 8];
        byte[] macKey = new byte[MacKeySize];

        try
        {
            HKDF.DeriveKey(
                HashAlgorithmName.SHA256, masterKey, encryptionKey, salt,
                "Crypto-CW/v2/encryption"u8);

            HKDF.DeriveKey(
                HashAlgorithmName.SHA256, masterKey, macKey, salt,
                "Crypto-CW/v2/authentication"u8);

            return (encryptionKey, macKey);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(macKey);
            throw;
        }
    }
}