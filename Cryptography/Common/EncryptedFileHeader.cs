using System.Buffers.Binary;

namespace Cryptography.Common;

internal sealed class EncryptedFileHeader
{
    internal const int IvSize = 16;
    internal const int SaltOffset = 33;
    internal const int Size = SaltOffset + KeyDerivation.SaltSize;
    internal const int TagSize = 32;

    private const byte Version = 2;
    private static ReadOnlySpan<byte> Magic => "CRCW"u8;

    private readonly byte[] _iv;
    private readonly byte[] _salt;

    public CipherOptions Options { get; }
    public long OriginalLength { get; }
    public ReadOnlyMemory<byte> Iv => _iv;
    public ReadOnlyMemory<byte> Salt => _salt;

    public EncryptedFileHeader(
        CipherOptions options, long originalLength,
        ReadOnlySpan<byte> iv, ReadOnlySpan<byte> salt)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        long ciphertextLength =
            CipherContext.GetCiphertextLength(originalLength, options);

        // Вся длина контейнера должна представляться типом long.
        if (ciphertextLength > long.MaxValue - Size - TagSize)
            throw new ArgumentOutOfRangeException(nameof(originalLength));

        int expectedIvSize = options.Mode == CipherMode.ECB ? 0 : IvSize;
        if (iv.Length != expectedIvSize)
            throw new ArgumentException("Некорректный размер IV.", nameof(iv));

        if (salt.Length != KeyDerivation.SaltSize)
            throw new ArgumentException("Некорректный размер соли.", nameof(salt));

        Options = options;
        OriginalLength = originalLength;
        _iv = iv.ToArray();
        _salt = salt.ToArray();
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
            header.AsSpan(9, 8), OriginalLength);

        _iv.AsSpan().CopyTo(header.AsSpan(17, IvSize));
        _salt.AsSpan().CopyTo(header.AsSpan(SaltOffset, KeyDerivation.SaltSize));
        return header;
    }

    public static EncryptedFileHeader Parse(ReadOnlySpan<byte> header)
    {
        if (header.Length != Size)
            throw new InvalidDataException("Некорректный размер заголовка.");

        if (!header[..4].SequenceEqual(Magic))
            throw new InvalidDataException("Неизвестный формат файла.");

        if (header[4] != Version)
            throw new InvalidDataException("Поддерживается только формат CRCW v2.");

        var options = new CipherOptions
        {
            Algorithm = (CipherAlgorithm)header[5],
            Mode = (CipherMode)header[6],
            Padding = (PaddingMode)header[7],
            KeySize = header[8] * 8
        };

        long originalLength = BinaryPrimitives.ReadInt64BigEndian(
            header.Slice(9, 8));

        ReadOnlySpan<byte> iv = header.Slice(17, IvSize);
        if (options.Mode == CipherMode.ECB)
        {
            foreach (byte value in iv)
            {
                if (value != 0)
                    throw new InvalidDataException("Режим ECB не использует IV.");
            }
            iv = ReadOnlySpan<byte>.Empty;
        }

        try
        {
            return new EncryptedFileHeader(
                options, originalLength, iv,
                header.Slice(SaltOffset, KeyDerivation.SaltSize));
        }
        catch (Exception ex) when (ex is ArgumentException or OverflowException)
        {
            throw new InvalidDataException("Некорректные параметры заголовка.", ex);
        }
    }
}