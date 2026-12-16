namespace Cryptography.Common;

public sealed class CipherOptions
{
    public CipherAlgorithm Algorithm { get; init; }
        = CipherAlgorithm.RC6;

    public CipherMode Mode { get; init; }
        = CipherMode.CBC;

    public PaddingMode Padding { get; init; }
        = PaddingMode.PKCS7;

    public int KeySize { get; init; } = 256;

    public void Validate()
    {
        if (!Enum.IsDefined(Algorithm))
        {
            throw new ArgumentOutOfRangeException(
                nameof(Algorithm),
                "Неизвестный алгоритм шифрования.");
        }

        if (!Enum.IsDefined(Mode))
        {
            throw new ArgumentOutOfRangeException(
                nameof(Mode),
                "Неизвестный режим шифрования.");
        }

        if (!Enum.IsDefined(Padding))
        {
            throw new ArgumentOutOfRangeException(
                nameof(Padding),
                "Неизвестный вид набивки.");
        }

        if (KeySize is not (128 or 192 or 256))
        {
            throw new ArgumentOutOfRangeException(
                nameof(KeySize),
                "Размер ключа должен составлять " +
                "128, 192 или 256 бит.");
        }

        bool requiresPadding =
            Mode is CipherMode.ECB or CipherMode.CBC;

        if (requiresPadding && Padding == PaddingMode.None)
        {
            throw new ArgumentException(
                $"Режим {Mode} требует выбора набивки.",
                nameof(Padding));
        }

        if (!requiresPadding && Padding != PaddingMode.None)
        {
            throw new ArgumentException(
                $"Режим {Mode} не требует набивки.",
                nameof(Padding));
        }
    }

    public void ValidateKey(ReadOnlySpan<byte> key)
    {
        Validate();

        int expectedLength = KeySize / 8;

        if (key.Length != expectedLength)
        {
            throw new ArgumentException(
                $"Ожидается ключ размером {expectedLength} байт.",
                nameof(key));
        }
    }
}