using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Common;

public static class CipherContext
{
    private const int BufferSize = 64 * 1024;


    public static async Task EncryptAsync(
        Stream input, Stream output, CipherOptions options,
        ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default)
    {
        ValidateStreams(input, output);
        ValidateSeekableInput(input);
        ArgumentNullException.ThrowIfNull(options);
        options.ValidateKey(key.Span);
        cancellationToken.ThrowIfCancellationRequested();

        long originalLength = input.Length - input.Position;
        byte[] salt = KeyDerivation.GenerateSalt();
        byte[] iv = options.Mode == CipherMode.ECB
            ? Array.Empty<byte>()
            : RandomNumberGenerator.GetBytes(EncryptedFileHeader.IvSize);

        if (options.Mode == CipherMode.CTR)
            iv[0] &= 0x7F;

        var header = new EncryptedFileHeader(options, originalLength, iv, salt);
        byte[] headerBytes = header.Serialize();

        var (encryptionKey, macKey) = KeyDerivation.Derive(key.Span, salt, options);
        try
        {
            using var mac = IncrementalHash.CreateHMAC(
                HashAlgorithmName.SHA256, macKey);

            mac.AppendData(headerBytes);
            await output.WriteAsync(headerBytes.AsMemory(), cancellationToken);

            await TransformPayloadAsync(
                input, output, options, encryptionKey, iv,
                originalLength, true, cancellationToken, mac);

            if (input.Position != input.Length)
                throw new IOException("Размер исходных данных изменился.");

            cancellationToken.ThrowIfCancellationRequested();
            byte[] tag = mac.GetHashAndReset();
            await output.WriteAsync(tag.AsMemory(), cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    public static async Task DecryptAsync(
        Stream input, Stream output, ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default)
    {
        ValidateStreams(input, output);
        ValidateSeekableInput(input);
        cancellationToken.ThrowIfCancellationRequested();

        var (header, headerBytes) = await ReadHeaderAsync(input, cancellationToken);
        header.Options.ValidateKey(key.Span);

        var (encryptionKey, macKey) = KeyDerivation.Derive(
            key.Span, header.Salt.Span, header.Options);

        try
        {
            await using FileStream verifiedPayload = CreateTemporaryStream();

            await VerifyAndCopyPayloadAsync(
                input, verifiedPayload, header, headerBytes, macKey,
                cancellationToken);

            verifiedPayload.Position = 0;
            await DecryptPayloadAsync(
                verifiedPayload, output, header.Options, encryptionKey,
                header.Iv, header.OriginalLength, cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    public static async Task<CipherOptions> ReadOptionsAsync(
        Stream input, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ValidateSeekableInput(input);

        long originalPosition = input.Position;
        try
        {
            var (header, _) = await ReadHeaderAsync(input, cancellationToken);
            return header.Options;
        }
        finally
        {
            input.Position = originalPosition;
        }
    }


    private static async Task VerifyAndCopyPayloadAsync(
        Stream input, Stream verifiedPayload, EncryptedFileHeader header,
        byte[] headerBytes, byte[] macKey, CancellationToken cancellationToken)
    {
        using var mac = IncrementalHash.CreateHMAC(
            HashAlgorithmName.SHA256, macKey);

        mac.AppendData(headerBytes);
        long remaining = GetCiphertextLength(header.OriginalLength, header.Options);
        byte[] buffer = new byte[BufferSize];

        try
        {
            while (remaining > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int count = (int)Math.Min(remaining, buffer.Length);

                await input.ReadExactlyAsync(
                    buffer.AsMemory(0, count), cancellationToken);

                mac.AppendData(buffer.AsSpan(0, count));
                await verifiedPayload.WriteAsync(
                    buffer.AsMemory(0, count), cancellationToken);

                remaining -= count;
            }

            byte[] suppliedTag = new byte[EncryptedFileHeader.TagSize];
            await input.ReadExactlyAsync(suppliedTag.AsMemory(), cancellationToken);

            if (input.Position != input.Length)
                throw new InvalidDataException("Некорректный размер контейнера.");

            cancellationToken.ThrowIfCancellationRequested();

            byte[] expectedTag = mac.GetHashAndReset();
            if (!CryptographicOperations.FixedTimeEquals(expectedTag, suppliedTag))
                throw new CryptographicException(
                    "Неверный ключ или нарушена целостность файла.");

            await verifiedPayload.FlushAsync(cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static FileStream CreateTemporaryStream()
    {
        string path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous | FileOptions.DeleteOnClose,
            BufferSize = BufferSize
        };

        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() ||
            OperatingSystem.IsFreeBSD())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(path, options);
    }


    internal static long GetCiphertextLength(
        long originalLength, CipherOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        ISymmetricCipher cipher = CipherFactory.Create(options.Algorithm);
        IPadding? padding = PaddingFactory.Create(options.Padding);

        return CalculateCiphertextLength(originalLength, cipher.BlockSize, padding);
    }

    internal static Task EncryptPayloadAsync(
        Stream input, Stream output, CipherOptions options,
        ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> iv, long originalLength,
        CancellationToken cancellationToken = default)
    {
        return TransformPayloadAsync(
            input, output, options, key, iv, originalLength, true, cancellationToken);
    }

    internal static Task DecryptPayloadAsync(
        Stream input, Stream output, CipherOptions options,
        ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> iv, long originalLength,
        CancellationToken cancellationToken = default)
    {
        return TransformPayloadAsync(
            input, output, options, key, iv, originalLength, false, cancellationToken);
    }

    private static async Task TransformPayloadAsync(
        Stream input, Stream output, CipherOptions options,
        ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> iv, long originalLength,
        bool encrypting, CancellationToken cancellationToken,
        IncrementalHash? encryptionMac = null)
    {
        ValidateStreams(input, output);
        ArgumentNullException.ThrowIfNull(options);
        options.ValidateKey(key.Span);
        cancellationToken.ThrowIfCancellationRequested();

        ISymmetricCipher cipher = CipherFactory.Create(options.Algorithm);
        IPadding? padding = PaddingFactory.Create(options.Padding);
        int blockSize = cipher.BlockSize;

        CalculateCiphertextLength(originalLength, blockSize, padding);
        cipher.SetKey(key.Span);
        ICipherMode mode = ModeFactory.Create(options.Mode, cipher, iv.Span, encrypting);

        int tailLength = (int)(originalLength % blockSize);
        long fullLength = originalLength - tailLength;
        int alignedBufferSize = BufferSize - BufferSize % blockSize;
        byte[] buffer = new byte[alignedBufferSize];

        try
        {
            await TransformFullBlocksAsync(
                input, output, mode, buffer, fullLength, cancellationToken,
                encryptionMac);

            bool paddedTail = padding is not null &&
                (tailLength != 0 || padding.AddsBlockWhenAligned);

            if (!paddedTail && tailLength == 0)
                return;

            if (encrypting)
                await EncryptTailAsync(
                    input, output, mode, padding, buffer, tailLength,
                    cancellationToken, encryptionMac);
            else
                await DecryptTailAsync(
                    input, output, mode, padding, buffer, tailLength, cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static async Task TransformFullBlocksAsync(
        Stream input, Stream output, ICipherMode mode, byte[] buffer,
        long remaining, CancellationToken cancellationToken,
        IncrementalHash? encryptionMac)
    {
        int blockSize = mode.BlockSize;
        while (remaining > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int count = (int)Math.Min(remaining, buffer.Length);

            await input.ReadExactlyAsync(buffer.AsMemory(0, count), cancellationToken);
            for (int offset = 0; offset < count; offset += blockSize)
            {
                mode.TransformBlock(
                    buffer.AsSpan(offset, blockSize), buffer.AsSpan(offset, blockSize));
            }

            encryptionMac?.AppendData(buffer.AsSpan(0, count));
            await output.WriteAsync(buffer.AsMemory(0, count), cancellationToken);
            remaining -= count;
        }
    }

    private static async Task EncryptTailAsync(
        Stream input, Stream output, ICipherMode mode, IPadding? padding,
        byte[] buffer, int tailLength, CancellationToken cancellationToken,
        IncrementalHash? encryptionMac)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (tailLength > 0)
            await input.ReadExactlyAsync(
                buffer.AsMemory(0, tailLength), cancellationToken);

        int length = tailLength;
        if (padding is not null)
            length = padding.Pad(
                buffer.AsSpan(0, tailLength), buffer.AsSpan(0, mode.BlockSize));

        if (length == 0)
            return;

        mode.TransformBlock(buffer.AsSpan(0, length), buffer.AsSpan(0, length));
        encryptionMac?.AppendData(buffer.AsSpan(0, length));
        await output.WriteAsync(buffer.AsMemory(0, length), cancellationToken);
    }

    private static async Task DecryptTailAsync(
        Stream input, Stream output, ICipherMode mode, IPadding? padding,
        byte[] buffer, int tailLength, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        int length = padding is null ? tailLength : mode.BlockSize;

        await input.ReadExactlyAsync(buffer.AsMemory(0, length), cancellationToken);
        mode.TransformBlock(buffer.AsSpan(0, length), buffer.AsSpan(0, length));

        int usefulLength = padding is null
            ? tailLength
            : padding.Unpad(buffer.AsSpan(0, length), tailLength);

        if (usefulLength > 0)
            await output.WriteAsync(buffer.AsMemory(0, usefulLength), cancellationToken);
    }

    private static async Task<(EncryptedFileHeader Header, byte[] Bytes)> ReadHeaderAsync(
        Stream input, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (input.Length - input.Position <
            EncryptedFileHeader.Size + EncryptedFileHeader.TagSize)
            throw new InvalidDataException("Неполный зашифрованный контейнер.");

        byte[] headerBytes = new byte[EncryptedFileHeader.Size];
        await input.ReadExactlyAsync(headerBytes.AsMemory(), cancellationToken);
        EncryptedFileHeader header = EncryptedFileHeader.Parse(headerBytes);

        long expected = GetCiphertextLength(header.OriginalLength, header.Options);
        long actual = input.Length - input.Position - EncryptedFileHeader.TagSize;

        if (expected != actual)
            throw new InvalidDataException(
                "Размер шифртекста не соответствует заголовку.");

        return (header, headerBytes);
    }

    private static long CalculateCiphertextLength(
        long originalLength, int blockSize, IPadding? padding)
    {
        if (originalLength < 0)
            throw new ArgumentOutOfRangeException(nameof(originalLength));

        if (padding is null)
            return originalLength;

        long remainder = originalLength % blockSize;
        if (remainder == 0 && !padding.AddsBlockWhenAligned)
            return originalLength;

        return checked(originalLength + (blockSize - remainder));
    }

    private static void ValidateStreams(Stream input, Stream output)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);

        if (!input.CanRead)
            throw new ArgumentException("Входной поток недоступен для чтения.", nameof(input));

        if (!output.CanWrite)
            throw new ArgumentException("Выходной поток недоступен для записи.", nameof(output));

        if (ReferenceEquals(input, output))
            throw new ArgumentException("Входной и выходной потоки должны различаться.");
    }

    private static void ValidateSeekableInput(Stream input)
    {
        if (!input.CanRead)
            throw new ArgumentException("Входной поток недоступен для чтения.", nameof(input));

        if (!input.CanSeek)
            throw new ArgumentException("Входной поток должен поддерживать позиционирование.", nameof(input));

        if (input.Position < 0 || input.Position > input.Length)
            throw new ArgumentException("Некорректная позиция входного потока.", nameof(input));
    }
}