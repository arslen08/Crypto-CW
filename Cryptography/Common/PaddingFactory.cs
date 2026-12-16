using Cryptography.Interfaces;
using Cryptography.Padding;

namespace Cryptography.Common;

public static class PaddingFactory
{
    public static IPadding? Create(PaddingMode padding)
    {
        return padding switch
        {
            PaddingMode.None => null,

            PaddingMode.Zero =>
                new ZeroPadding(),

            PaddingMode.PKCS7 =>
                new Pkcs7Padding(),

            PaddingMode.ANSI_X923 =>
                new AnsiX923Padding(),

            PaddingMode.ISO10126 =>
                new Iso10126Padding(),

            _ => throw new ArgumentOutOfRangeException(
                nameof(padding),
                "Неизвестный вид набивки.")
        };
    }
}