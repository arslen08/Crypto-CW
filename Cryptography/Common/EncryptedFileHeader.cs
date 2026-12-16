using System.Buffers.Binary;

namespace Cryptography.Common;

internal sealed class EncryptedFileHeader
{
    internal const int Size = 33;

    internal const int IvSize = 16;

    private const byte Version = 1;

    private static ReadOnlySpan<byte> Magic => "CRCW"u8;

    private readonly byte[] _iv;

    public CipherOptions Options { get; }

    public long OriginalLength { get; }

    public ReadOnlyMemory<byte> Iv => _iv;

    public EncryptedFileHeader(
        CipherOptions options,
        long originalLength,
        ReadOnlySpan<byte> iv)
    {
        ArgumentNullException.ThrowIfNull(options);

        options.Validate();

        CipherContext.GetCiphertextLength(
            originalLength, options);

        int expectedIvSize = options.Mode == CipherMode.ECB
            ? 0
            : IvSize;

        if (iv.Length != expectedIvSize)
        {
            throw new ArgumentException(
                "Некорректный размер IV.",
                nameof(iv));
        }

        Options = options;
        OriginalLength = originalLength;

        _iv = iv.ToArray();
    }

    public byte[] Serialize()
    {
        byte[] header = new byte[Size];

        Magic.CopyTo(header.AsSpan(0, 4));

        header[4] = Version;

        header[5] = (byte)Options.Algorithm;

        header[6] = (byte)Options.Mode;

        header[7] = (byte)Options.Padding;

        header[8] = (byte)(Options.KeySize / 8);

        BinaryPrimitives.WriteInt64BigEndian(
            header.AsSpan(9, 8),
            OriginalLength);

        _iv.AsSpan().CopyTo(
            header.AsSpan(17, IvSize));

        return header;
    }

    public static EncryptedFileHeader Parse(
        ReadOnlySpan<byte> header)
    {
        if (header.Length != Size)
        {
            throw new InvalidDataException(
                "Некорректный размер заголовка.");
        }

        if (!header[..4].SequenceEqual(Magic))
        {
            throw new InvalidDataException(
                "Неизвестный формат файла.");
        }

        if (header[4] != Version)
        {
            throw new InvalidDataException(
                "Неподдерживаемая версия формата.");
        }

        var options = new CipherOptions
        {
            Algorithm = (CipherAlgorithm)header[5],

            Mode = (CipherMode)header[6],

            Padding = (PaddingMode)header[7],

            KeySize = header[8] * 8
        };

        long originalLength =
            BinaryPrimitives.ReadInt64BigEndian(
                header.Slice(9, 8));

        ReadOnlySpan<byte> iv =
            header.Slice(17, IvSize);

        if (options.Mode == CipherMode.ECB)
        {
            foreach (byte value in iv)
            {
                if (value != 0)
                {
                    throw new InvalidDataException(
                        "Режим ECB не использует IV.");
                }
            }

            iv = ReadOnlySpan<byte>.Empty;
        }

        try
        {
            return new EncryptedFileHeader(
                options,
                originalLength,
                iv);
        }
        catch (Exception ex) when (
            ex is ArgumentException or OverflowException)
        {
            throw new InvalidDataException(
                "Некорректные параметры заголовка.",
                ex);
        }
    }
}