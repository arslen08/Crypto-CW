using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Common;

public static class CipherContext
{
    private const int BufferSize = 64 * 1024;


    internal static long GetCiphertextLength(
        long originalLength,
        CipherOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        options.Validate();

        ISymmetricCipher cipher =
            CipherFactory.Create(options.Algorithm);

        IPadding? padding =
            PaddingFactory.Create(options.Padding);

        return CalculateCiphertextLength(
            originalLength,
            cipher.BlockSize,
            padding);
    }

    internal static Task EncryptPayloadAsync(
        Stream input,
        Stream output,
        CipherOptions options,
        ReadOnlyMemory<byte> key,
        ReadOnlyMemory<byte> iv,
        long originalLength,
        CancellationToken cancellationToken = default)
    {
        return TransformPayloadAsync(
            input,
            output,
            options,
            key,
            iv,
            originalLength,
            encrypting: true,
            cancellationToken);
    }

    internal static Task DecryptPayloadAsync(
        Stream input,
        Stream output,
        CipherOptions options,
        ReadOnlyMemory<byte> key,
        ReadOnlyMemory<byte> iv,
        long originalLength,
        CancellationToken cancellationToken = default)
    {
        return TransformPayloadAsync(
            input,
            output,
            options,
            key,
            iv,
            originalLength,
            encrypting: false,
            cancellationToken);
    }


    private static async Task TransformPayloadAsync(
        Stream input,
        Stream output,
        CipherOptions options,
        ReadOnlyMemory<byte> key,
        ReadOnlyMemory<byte> iv,
        long originalLength,
        bool encrypting,
        CancellationToken cancellationToken)
    {
        ValidateStreams(input, output);

        ArgumentNullException.ThrowIfNull(options);

        options.ValidateKey(key.Span);

        cancellationToken.ThrowIfCancellationRequested();

        ISymmetricCipher cipher =
            CipherFactory.Create(options.Algorithm);

        IPadding? padding =
            PaddingFactory.Create(options.Padding);

        int blockSize = cipher.BlockSize;

        CalculateCiphertextLength(
            originalLength,
            blockSize,
            padding);

        cipher.SetKey(key.Span);

        ICipherMode mode = ModeFactory.Create(
            options.Mode,
            cipher,
            iv.Span,
            encrypting);

        int tailLength =
            (int)(originalLength % blockSize);

        long fullLength =
            originalLength - tailLength;

        int alignedBufferSize =
            BufferSize - BufferSize % blockSize;

        byte[] buffer = new byte[alignedBufferSize];

        try
        {
            await TransformFullBlocksAsync(
                input,
                output,
                mode,
                buffer,
                fullLength,
                cancellationToken);

            bool paddedTail = padding is not null &&
                (tailLength != 0 ||
                 padding.AddsBlockWhenAligned);

            if (!paddedTail && tailLength == 0)
            {
                return;
            }

            if (encrypting)
            {
                await EncryptTailAsync(
                    input,
                    output,
                    mode,
                    padding,
                    buffer,
                    tailLength,
                    cancellationToken);
            }
            else
            {
                await DecryptTailAsync(
                    input,
                    output,
                    mode,
                    padding,
                    buffer,
                    tailLength,
                    cancellationToken);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static async Task TransformFullBlocksAsync(
        Stream input,
        Stream output,
        ICipherMode mode,
        byte[] buffer,
        long remaining,
        CancellationToken cancellationToken)
    {
        int blockSize = mode.BlockSize;

        while (remaining > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();

            int count = (int)Math.Min(
                remaining,
                buffer.Length);

            await input.ReadExactlyAsync(
                buffer.AsMemory(0, count),
                cancellationToken);

            for (int offset = 0;
                 offset < count;
                 offset += blockSize)
            {
                mode.TransformBlock(
                    buffer.AsSpan(offset, blockSize),
                    buffer.AsSpan(offset, blockSize));
            }

            await output.WriteAsync(
                buffer.AsMemory(0, count),
                cancellationToken);

            remaining -= count;
        }
    }


    private static async Task EncryptTailAsync(
        Stream input,
        Stream output,
        ICipherMode mode,
        IPadding? padding,
        byte[] buffer,
        int tailLength,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (tailLength > 0)
        {
            await input.ReadExactlyAsync(
                buffer.AsMemory(0, tailLength),
                cancellationToken);
        }

        int length = tailLength;

        if (padding is not null)
        {
            length = padding.Pad(
                buffer.AsSpan(0, tailLength),
                buffer.AsSpan(0, mode.BlockSize));
        }

        if (length == 0)
        {
            return;
        }

        mode.TransformBlock(
            buffer.AsSpan(0, length),
            buffer.AsSpan(0, length));

        await output.WriteAsync(
            buffer.AsMemory(0, length),
            cancellationToken);
    }

    private static async Task DecryptTailAsync(
        Stream input,
        Stream output,
        ICipherMode mode,
        IPadding? padding,
        byte[] buffer,
        int tailLength,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        int length = padding is null
            ? tailLength
            : mode.BlockSize;

        await input.ReadExactlyAsync(
            buffer.AsMemory(0, length),
            cancellationToken);

        mode.TransformBlock(
            buffer.AsSpan(0, length),
            buffer.AsSpan(0, length));

        int usefulLength = padding is null
            ? tailLength
            : padding.Unpad(
                buffer.AsSpan(0, length),
                tailLength);

        if (usefulLength > 0)
        {
            await output.WriteAsync(
                buffer.AsMemory(0, usefulLength),
                cancellationToken);
        }
    }


    private static long CalculateCiphertextLength(
        long originalLength,
        int blockSize,
        IPadding? padding)
    {
        if (originalLength < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(originalLength));
        }

        if (padding is null)
        {
            return originalLength;
        }

        long remainder =
            originalLength % blockSize;

        if (remainder == 0 &&
            !padding.AddsBlockWhenAligned)
        {
            return originalLength;
        }

        return checked(
            originalLength + blockSize - remainder);
    }

    private static void ValidateStreams(
        Stream input,
        Stream output)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);

        if (!input.CanRead)
        {
            throw new ArgumentException(
                "Входной поток недоступен для чтения.",
                nameof(input));
        }

        if (!output.CanWrite)
        {
            throw new ArgumentException(
                "Выходной поток недоступен для записи.",
                nameof(output));
        }

        if (ReferenceEquals(input, output))
        {
            throw new ArgumentException(
                "Входной и выходной потоки " +
                "должны быть различными.");
        }
    }
}