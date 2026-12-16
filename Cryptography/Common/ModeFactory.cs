using Cryptography.Interfaces;
using Cryptography.Modes;

namespace Cryptography.Common;

public static class ModeFactory
{
    public static ICipherMode Create(
        CipherMode mode,
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> iv,
        bool encrypting)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        if (mode == CipherMode.ECB && !iv.IsEmpty)
        {
            throw new ArgumentException(
                "Режим ECB не использует IV.",
                nameof(iv));
        }

        return mode switch
        {
            CipherMode.ECB =>
                new EcbMode(cipher, encrypting),

            CipherMode.CBC =>
                new CbcMode(cipher, iv, encrypting),

            CipherMode.CFB =>
                new CfbMode(cipher, iv, encrypting),

            CipherMode.OFB =>
                new OfbMode(cipher, iv),

            CipherMode.CTR =>
                new CtrMode(cipher, iv),

            _ => throw new ArgumentOutOfRangeException(
                nameof(mode),
                "Неизвестный режим шифрования.")
        };
    }
}