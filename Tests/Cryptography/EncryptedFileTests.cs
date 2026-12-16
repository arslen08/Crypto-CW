using Cryptography.Common;

namespace Tests.Cryptography;

public sealed class EncryptedFileTests
{
    [Theory]
    [MemberData(
        nameof(CipherContextTests.Configurations),
        MemberType = typeof(CipherContextTests))]
    public async Task RoundTripAllConfigurations(
        CipherAlgorithm algorithm,
        CipherMode mode,
        PaddingMode padding,
        int keySize)
    {
        var options = new CipherOptions
        {
            Algorithm = algorithm,
            Mode = mode,
            Padding = padding,
            KeySize = keySize
        };

        var random = new Random(42);

        byte[] key = new byte[keySize / 8];

        random.NextBytes(key);

        int[] lengths =
        {
            0, 1, 15, 16, 17,
            31, 32, 37, 64, 257
        };

        foreach (int length in lengths)
        {
            byte[] original = new byte[length];

            random.NextBytes(original);

            if (length > 0)
            {
                original[^1] = 0;
            }

            if (length > 1)
            {
                original[^2] = 0;
            }

            using var input =
                new MemoryStream(original);

            using var encrypted =
                new MemoryStream();

            await CipherContext.EncryptAsync(
                input,
                encrypted,
                options,
                key);

            long expectedLength =
                EncryptedFileHeader.Size +
                CipherContext.GetCiphertextLength(
                    original.Length,
                    options);

            Assert.Equal(
                expectedLength,
                encrypted.Length);

            encrypted.Position = 0;

            CipherOptions restoredOptions =
                await CipherContext.ReadOptionsAsync(
                    encrypted);

            Assert.Equal(
                options.Algorithm,
                restoredOptions.Algorithm);

            Assert.Equal(
                options.Mode,
                restoredOptions.Mode);

            Assert.Equal(
                options.Padding,
                restoredOptions.Padding);

            Assert.Equal(
                options.KeySize,
                restoredOptions.KeySize);

            Assert.Equal(0L, encrypted.Position);

            using var decrypted =
                new MemoryStream();

            await CipherContext.DecryptAsync(
                encrypted,
                decrypted,
                key);

            Assert.Equal(
                original,
                decrypted.ToArray());

            Assert.Equal(
                encrypted.Length,
                encrypted.Position);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InvalidContainerLengthIsRejected(
        bool appendExtraByte)
    {
        using var input =
            new MemoryStream(new byte[37]);

        using var encrypted =
            new MemoryStream();

        byte[] key = new byte[32];

        await CipherContext.EncryptAsync(
            input,
            encrypted,
            new CipherOptions(),
            key);

        byte[] container = encrypted.ToArray();

        byte[] invalid;

        if (appendExtraByte)
        {
            invalid = new byte[container.Length + 1];

            container.CopyTo(invalid, 0);
        }
        else
        {
            invalid = container[..^1];
        }

        using var invalidInput =
            new MemoryStream(invalid);

        using var output =
            new MemoryStream();

        await Assert.ThrowsAsync<InvalidDataException>(
            () => CipherContext.DecryptAsync(
                invalidInput,
                output,
                key));

        Assert.Equal(0L, output.Length);
    }

    [Fact]
    public async Task InvalidKeyLengthIsRejected()
    {
        var options = new CipherOptions
        {
            KeySize = 256
        };

        using var input =
            new MemoryStream(new byte[37]);

        using var encrypted =
            new MemoryStream();

        await Assert.ThrowsAsync<ArgumentException>(
            () => CipherContext.EncryptAsync(
                input,
                encrypted,
                options,
                new byte[16]));

        Assert.Equal(0L, encrypted.Length);

        await CipherContext.EncryptAsync(
            input,
            encrypted,
            options,
            new byte[32]);

        encrypted.Position = 0;

        using var decrypted =
            new MemoryStream();

        await Assert.ThrowsAsync<ArgumentException>(
            () => CipherContext.DecryptAsync(
                encrypted,
                decrypted,
                new byte[16]));

        Assert.Equal(0L, decrypted.Length);
    }

    [Theory]
    [InlineData(CipherMode.CBC, PaddingMode.PKCS7)]
    [InlineData(CipherMode.CFB, PaddingMode.None)]
    [InlineData(CipherMode.OFB, PaddingMode.None)]
    [InlineData(CipherMode.CTR, PaddingMode.None)]
    public async Task EachEncryptionGeneratesNewIv(
        CipherMode mode,
        PaddingMode padding)
    {
        var options = new CipherOptions
        {
            Mode = mode,
            Padding = padding
        };

        byte[] original = new byte[64];

        byte[] key = new byte[32];

        using var input =
            new MemoryStream(original);

        using var first =
            new MemoryStream();

        using var second =
            new MemoryStream();

        await CipherContext.EncryptAsync(
            input,
            first,
            options,
            key);

        input.Position = 0;

        await CipherContext.EncryptAsync(
            input,
            second,
            options,
            key);

        byte[] firstContainer =
            first.ToArray();

        byte[] secondContainer =
            second.ToArray();

        var firstHeader =
            EncryptedFileHeader.Parse(
                firstContainer.AsSpan(
                    0, EncryptedFileHeader.Size));

        var secondHeader =
            EncryptedFileHeader.Parse(
                secondContainer.AsSpan(
                    0, EncryptedFileHeader.Size));

        Assert.False(
            firstHeader.Iv.Span.SequenceEqual(
                secondHeader.Iv.Span));

        Assert.False(
            firstContainer.AsSpan(
                EncryptedFileHeader.Size)
            .SequenceEqual(
                secondContainer.AsSpan(
                    EncryptedFileHeader.Size)));
    }

    [Fact]
    public async Task NonZeroStreamPositionIsSupported()
    {
        byte[] original =
            Convert.FromHexString("414243444546");

        byte[] key = new byte[32];

        using var input =
            new MemoryStream(original);

        input.Position = 2;

        using var encrypted =
            new MemoryStream();

        encrypted.Write(new byte[10]);

        await CipherContext.EncryptAsync(
            input,
            encrypted,
            new CipherOptions(),
            key);

        encrypted.Position = 10;

        await CipherContext.ReadOptionsAsync(
            encrypted);

        Assert.Equal(10L, encrypted.Position);

        using var decrypted =
            new MemoryStream();

        await CipherContext.DecryptAsync(
            encrypted,
            decrypted,
            key);

        Assert.Equal(
            original[2..],
            decrypted.ToArray());
    }

    [Fact]
    public async Task InvalidMagicIsRejected()
    {
        using var input =
            new MemoryStream(new byte[32]);

        using var encrypted =
            new MemoryStream();

        byte[] key = new byte[32];

        await CipherContext.EncryptAsync(
            input,
            encrypted,
            new CipherOptions(),
            key);

        byte[] invalid = encrypted.ToArray();

        invalid[0] = 0;

        using var invalidInput =
            new MemoryStream(invalid);

        using var output =
            new MemoryStream();

        await Assert.ThrowsAsync<InvalidDataException>(
            () => CipherContext.DecryptAsync(
                invalidInput,
                output,
                key));

        Assert.Equal(0L, output.Length);
    }

    [Fact]
    public async Task CancelledEncryptionWritesNothing()
    {
        using var input =
            new MemoryStream(new byte[64]);

        using var output =
            new MemoryStream();

        using var cancellation =
            new CancellationTokenSource();

        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<
            OperationCanceledException>(
                () => CipherContext.EncryptAsync(
                    input,
                    output,
                    new CipherOptions(),
                    new byte[32],
                    cancellation.Token));

        Assert.Equal(0L, output.Length);
    }
}