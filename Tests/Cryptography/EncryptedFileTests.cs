using System.Security.Cryptography;
using Cryptography.Common;
using CipherMode = Cryptography.Common.CipherMode;
using PaddingMode = Cryptography.Common.PaddingMode;

namespace Tests.Cryptography;

public sealed class EncryptedFileTests
{
    [Theory]
    [MemberData(nameof(CipherContextTests.Configurations),
        MemberType = typeof(CipherContextTests))]
    public async Task RoundTripAllConfigurations(
        CipherAlgorithm algorithm, CipherMode mode, PaddingMode padding, int keySize)
    {
        var options = new CipherOptions
        {
            Algorithm = algorithm, Mode = mode, Padding = padding, KeySize = keySize
        };

        var random = new Random(42);
        byte[] key = new byte[keySize / 8];
        random.NextBytes(key);

        foreach (int length in new[] { 0, 1, 15, 16, 17, 31, 32, 37, 64, 257 })
        {
            byte[] original = new byte[length];
            random.NextBytes(original);
            if (length > 0) original[^1] = 0;
            if (length > 1) original[^2] = 0;

            using var input = new MemoryStream(original);
            using var encrypted = new MemoryStream();

            await CipherContext.EncryptAsync(input, encrypted, options, key);
            long expectedLength = EncryptedFileHeader.Size +
                CipherContext.GetCiphertextLength(length, options) +
                EncryptedFileHeader.TagSize;
            Assert.Equal(expectedLength, encrypted.Length);

            encrypted.Position = 0;
            CipherOptions restored = await CipherContext.ReadOptionsAsync(encrypted);
            Assert.Equal(options.Algorithm, restored.Algorithm);
            Assert.Equal(options.Mode, restored.Mode);
            Assert.Equal(options.Padding, restored.Padding);
            Assert.Equal(options.KeySize, restored.KeySize);
            Assert.Equal(0L, encrypted.Position);

            using var decrypted = new MemoryStream();
            await CipherContext.DecryptAsync(encrypted, decrypted, key);
            Assert.Equal(original, decrypted.ToArray());
            Assert.Equal(encrypted.Length, encrypted.Position);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InvalidContainerLengthIsRejected(bool appendExtraByte)
    {
        byte[] key = new byte[32];
        byte[] container = await Encrypt(new byte[37], new CipherOptions(), key);

        byte[] invalid = appendExtraByte ? new byte[container.Length + 1] : container[..^1];
        if (appendExtraByte) container.CopyTo(invalid, 0);

        using var input = new MemoryStream(invalid);
        using var output = new MemoryStream();

        await Assert.ThrowsAsync<InvalidDataException>(
            () => CipherContext.DecryptAsync(input, output, key));
        Assert.Equal(0L, output.Length);
    }

    [Fact]
    public async Task InvalidKeyLengthIsRejected()
    {
        var options = new CipherOptions();
        using var input = new MemoryStream(new byte[37]);
        using var encrypted = new MemoryStream();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            CipherContext.EncryptAsync(input, encrypted, options, new byte[16]));
        Assert.Equal(0L, encrypted.Length);

        await CipherContext.EncryptAsync(input, encrypted, options, new byte[32]);
        encrypted.Position = 0;
        using var output = new MemoryStream();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            CipherContext.DecryptAsync(encrypted, output, new byte[16]));
        Assert.Equal(0L, output.Length);
    }

    [Theory]
    [InlineData(CipherMode.CBC, PaddingMode.PKCS7)]
    [InlineData(CipherMode.CFB, PaddingMode.None)]
    [InlineData(CipherMode.OFB, PaddingMode.None)]
    [InlineData(CipherMode.CTR, PaddingMode.None)]
    public async Task EachEncryptionGeneratesNewIvAndSalt(CipherMode mode, PaddingMode padding)
    {
        var options = new CipherOptions { Mode = mode, Padding = padding };
        byte[] key = new byte[32];
        byte[] first = await Encrypt(new byte[64], options, key);
        byte[] second = await Encrypt(new byte[64], options, key);

        var h1 = EncryptedFileHeader.Parse(first.AsSpan(0, EncryptedFileHeader.Size));
        var h2 = EncryptedFileHeader.Parse(second.AsSpan(0, EncryptedFileHeader.Size));

        Assert.False(h1.Iv.Span.SequenceEqual(h2.Iv.Span));
        Assert.False(h1.Salt.Span.SequenceEqual(h2.Salt.Span));
        Assert.False(GetPayload(first).SequenceEqual(GetPayload(second)));
    }

    [Fact]
    public async Task NonZeroStreamPositionIsSupported()
    {
        byte[] original = Convert.FromHexString("414243444546");
        byte[] key = new byte[32];
        using var input = new MemoryStream(original);
        input.Position = 2;

        using var encrypted = new MemoryStream();
        encrypted.Write(new byte[10]);

        await CipherContext.EncryptAsync(input, encrypted, new CipherOptions(), key);
        encrypted.Position = 10;
        await CipherContext.ReadOptionsAsync(encrypted);
        Assert.Equal(10L, encrypted.Position);

        using var output = new MemoryStream();
        await CipherContext.DecryptAsync(encrypted, output, key);
        Assert.Equal(original[2..], output.ToArray());
    }

    [Fact]
    public async Task InvalidMagicIsRejected()
    {
        byte[] key = new byte[32];
        byte[] container = await Encrypt(new byte[32], new CipherOptions(), key);
        container[0] = 0;

        using var input = new MemoryStream(container);
        using var output = new MemoryStream();
        await Assert.ThrowsAsync<InvalidDataException>(
            () => CipherContext.DecryptAsync(input, output, key));
        Assert.Equal(0L, output.Length);
    }

    [Fact]
    public async Task CancelledEncryptionWritesNothing()
    {
        using var input = new MemoryStream(new byte[64]);
        using var output = new MemoryStream();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            CipherContext.EncryptAsync(
                input, output, new CipherOptions(), new byte[32], cancellation.Token));
        Assert.Equal(0L, output.Length);
    }


    [Theory]
    [InlineData(CipherMode.ECB, PaddingMode.Zero, 0)]
    [InlineData(CipherMode.CBC, PaddingMode.PKCS7, 37)]
    [InlineData(CipherMode.CFB, PaddingMode.None, 17)]
    [InlineData(CipherMode.OFB, PaddingMode.None, 17)]
    [InlineData(CipherMode.CTR, PaddingMode.None, 0)]
    public async Task WrongKeyOfCorrectLengthWritesNothing(
        CipherMode mode, PaddingMode padding, int length)
    {
        var options = new CipherOptions { Mode = mode, Padding = padding };
        byte[] key = new byte[32];
        byte[] container = await Encrypt(new byte[length], options, key);

        key[0] = 1;
        await AssertAuthenticationFailure(container, key);
    }

    [Theory]
    [InlineData(5)]   
    [InlineData(16)]  
    [InlineData(17)]  
    [InlineData(33)] 
    [InlineData(49)]  
    [InlineData(-1)]  
    public async Task TamperedContainerWritesNothing(int offset)
    {
        byte[] key = new byte[32];
        byte[] container = await Encrypt(new byte[37], new CipherOptions(), key);

        int index = offset == -1 ? container.Length - 1 : offset;
        container[index] ^= offset == 5 ? (byte)3 : (byte)1;

        await AssertAuthenticationFailure(container, key);
    }

    [Fact]
    public async Task TagMatchesIndependentHmacCalculation()
    {
        byte[] key = new byte[32];
        byte[] original = new byte[64 * 1024 + 37];
        new Random(42).NextBytes(original);

        byte[] container = await Encrypt(original, new CipherOptions(), key);
        var header = EncryptedFileHeader.Parse(container.AsSpan(0, EncryptedFileHeader.Size));
        var (encryptionKey, macKey) = KeyDerivation.Derive(key, header.Salt.Span, header.Options);

        try
        {
            byte[] expectedTag = HMACSHA256.HashData(
                macKey, container.AsSpan(0, container.Length - EncryptedFileHeader.TagSize));
            Assert.Equal(expectedTag, container[^EncryptedFileHeader.TagSize..]);

            using var rawInput = new MemoryStream(original);
            using var rawEncrypted = new MemoryStream();
            await CipherContext.EncryptPayloadAsync(
                rawInput, rawEncrypted, header.Options, encryptionKey,
                header.Iv, original.Length);

            Assert.Equal(rawEncrypted.ToArray(), GetPayload(container));

            using var input = new MemoryStream(container);
            using var output = new MemoryStream();
            await CipherContext.DecryptAsync(input, output, key);
            Assert.Equal(original, output.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encryptionKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    [Fact]
    public async Task EcbAlsoUsesFreshSaltAndDerivedKey()
    {
        var options = new CipherOptions { Mode = CipherMode.ECB };
        byte[] key = new byte[32];
        byte[] first = await Encrypt(new byte[64], options, key);
        byte[] second = await Encrypt(new byte[64], options, key);

        var h1 = EncryptedFileHeader.Parse(first.AsSpan(0, EncryptedFileHeader.Size));
        var h2 = EncryptedFileHeader.Parse(second.AsSpan(0, EncryptedFileHeader.Size));

        Assert.True(h1.Iv.IsEmpty);
        Assert.True(h2.Iv.IsEmpty);
        Assert.False(h1.Salt.Span.SequenceEqual(h2.Salt.Span));
        Assert.False(GetPayload(first).SequenceEqual(GetPayload(second)));
    }

    [Fact]
    public async Task CancelledDecryptionWritesNothing()
    {
        byte[] key = new byte[32];
        byte[] container = await Encrypt(new byte[64], new CipherOptions(), key);
        using var input = new MemoryStream(container);
        using var output = new MemoryStream();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            CipherContext.DecryptAsync(input, output, key, cancellation.Token));
        Assert.Equal(0L, output.Length);
    }

    [Fact]
    public async Task FailedAuthenticationPreservesExistingOutput()
    {
        byte[] key = new byte[32];
        byte[] container = await Encrypt(new byte[37], new CipherOptions(), key);
        container[^1] ^= 1;

        using var input = new MemoryStream(container);
        using var output = new MemoryStream();
        output.Write(new byte[] { 1, 2, 3 });

        await Assert.ThrowsAsync<CryptographicException>(
            () => CipherContext.DecryptAsync(input, output, key));

        Assert.Equal(new byte[] { 1, 2, 3 }, output.ToArray());
    }

    private static byte[] GetPayload(byte[] container) =>
        container[EncryptedFileHeader.Size..^EncryptedFileHeader.TagSize];

    private static async Task<byte[]> Encrypt(byte[] original, CipherOptions options, byte[] key)
    {
        using var input = new MemoryStream(original);
        using var output = new MemoryStream();
        await CipherContext.EncryptAsync(input, output, options, key);
        return output.ToArray();
    }

    private static async Task AssertAuthenticationFailure(byte[] container, byte[] key)
    {
        using var input = new MemoryStream(container);
        using var output = new MemoryStream();
        await Assert.ThrowsAsync<CryptographicException>(
            () => CipherContext.DecryptAsync(input, output, key));
        Assert.Equal(0L, output.Length);
    }
}