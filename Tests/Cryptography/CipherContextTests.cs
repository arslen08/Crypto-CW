using Cryptography.Common;

namespace Tests.Cryptography;

public sealed class CipherContextTests
{
    public static IEnumerable<object[]> Configurations()
    {
        foreach (CipherAlgorithm algorithm
                 in Enum.GetValues<CipherAlgorithm>())
        {
            foreach (CipherMode mode
                     in Enum.GetValues<CipherMode>())
            {
                foreach (PaddingMode padding
                         in Enum.GetValues<PaddingMode>())
                {
                    bool requiresPadding =
                        mode is CipherMode.ECB
                            or CipherMode.CBC;

                    bool valid = requiresPadding
                        ? padding != PaddingMode.None
                        : padding == PaddingMode.None;

                    if (!valid)
                    {
                        continue;
                    }

                    foreach (int keySize
                             in new[] { 128, 192, 256 })
                    {
                        yield return new object[]
                        {
                            algorithm,
                            mode,
                            padding,
                            keySize
                        };
                    }
                }
            }
        }
    }

    [Theory]
    [MemberData(nameof(Configurations))]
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

        byte[] iv = mode == CipherMode.ECB
            ? Array.Empty<byte>()
            : new byte[16];

        random.NextBytes(key);
        random.NextBytes(iv);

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

            using var input = new MemoryStream(original);
            using var encrypted = new MemoryStream();

            await CipherContext.EncryptPayloadAsync(
                input,
                encrypted,
                options,
                key,
                iv,
                original.Length);

            long expectedLength = padding switch
            {
                PaddingMode.None => length,

                PaddingMode.Zero =>
                    ((length + 15L) / 16) * 16,

                _ => (length / 16L + 1) * 16
            };

            Assert.Equal(
                expectedLength,
                encrypted.Length);

            Assert.Equal(
                expectedLength,
                CipherContext.GetCiphertextLength(
                    original.Length, options));

            Assert.Equal(
                (long)original.Length,
                input.Position);

            encrypted.Position = 0;

            using var decrypted = new MemoryStream();

            await CipherContext.DecryptPayloadAsync(
                encrypted,
                decrypted,
                options,
                key,
                iv,
                original.Length);

            Assert.Equal(
                original,
                decrypted.ToArray());

            Assert.Equal(
                encrypted.Length,
                encrypted.Position);
        }
    }

    [Fact]
    public async Task LargePayloadAndShortReads()
    {
        var options = new CipherOptions
        {
            Algorithm = CipherAlgorithm.RC6,
            Mode = CipherMode.CBC,
            Padding = PaddingMode.PKCS7,
            KeySize = 256
        };

        byte[] original =
            new byte[64 * 1024 + 37];

        new Random(42).NextBytes(original);

        byte[] key = new byte[32];
        byte[] iv = new byte[16];

        using var input =
            new ShortReadStream(original);

        using var encrypted = new MemoryStream();

        await CipherContext.EncryptPayloadAsync(
            input,
            encrypted,
            options,
            key,
            iv,
            original.Length);

        using var encryptedInput =
            new ShortReadStream(encrypted.ToArray());

        using var decrypted = new MemoryStream();

        await CipherContext.DecryptPayloadAsync(
            encryptedInput,
            decrypted,
            options,
            key,
            iv,
            original.Length);

        Assert.Equal(
            original,
            decrypted.ToArray());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TruncatedInputThrows(
        bool encrypting)
    {
        var options = new CipherOptions();

        byte[] key = new byte[32];
        byte[] iv = new byte[16];

        using var input =
            new MemoryStream(new byte[16]);

        using var output = new MemoryStream();

        if (encrypting)
        {
            await Assert.ThrowsAsync<EndOfStreamException>(
                () => CipherContext.EncryptPayloadAsync(
                    input,
                    output,
                    options,
                    key,
                    iv,
                    17));
        }
        else
        {
            await Assert.ThrowsAsync<EndOfStreamException>(
                () => CipherContext.DecryptPayloadAsync(
                    input,
                    output,
                    options,
                    key,
                    iv,
                    17));
        }
    }

    [Fact]
    public async Task PayloadReaderLeavesFollowingBytesUntouched()
    {
        var options = new CipherOptions();

        byte[] key = new byte[32];
        byte[] iv = new byte[16];

        byte[] original = { 0x41, 0x42, 0x43 };

        using var input = new MemoryStream(original);
        using var encrypted = new MemoryStream();

        await CipherContext.EncryptPayloadAsync(
            input,
            encrypted,
            options,
            key,
            iv,
            original.Length);

        long payloadLength = encrypted.Length;

        byte[] suffix = new byte[32];

        Array.Fill(suffix, (byte)0xAB);

        encrypted.Write(suffix);

        encrypted.Position = 0;

        using var decrypted = new MemoryStream();

        await CipherContext.DecryptPayloadAsync(
            encrypted,
            decrypted,
            options,
            key,
            iv,
            original.Length);

        Assert.Equal(
            original,
            decrypted.ToArray());

        Assert.Equal(
            payloadLength,
            encrypted.Position);

        byte[] remaining = new byte[32];

        encrypted.ReadExactly(remaining);

        Assert.Equal(suffix, remaining);
    }

    [Fact]
    public void InvalidLengthRejected()
    {
        var options = new CipherOptions();

        Assert.Throws<ArgumentOutOfRangeException>(
            () => CipherContext.GetCiphertextLength(
                -1, options));

        Assert.Throws<OverflowException>(
            () => CipherContext.GetCiphertextLength(
                long.MaxValue, options));
    }

    [Fact]
    public async Task CancellationIsObservedEvenForEmptyPayload()
    {
        var options = new CipherOptions
        {
            Mode = CipherMode.CTR,
            Padding = PaddingMode.None
        };

        using var input = new MemoryStream();
        using var output = new MemoryStream();

        using var cancellation = new CancellationTokenSource();

        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => CipherContext.EncryptPayloadAsync(
                input,
                output,
                options,
                new byte[32],
                new byte[16],
                0,
                cancellation.Token));
    }

    [Fact]
    public async Task EcbMatchesManualPaddingAndBlockEncryption()
    {
        var options = new CipherOptions
        {
            Algorithm = CipherAlgorithm.RC6,
            Mode = CipherMode.ECB,
            Padding = PaddingMode.PKCS7,
            KeySize = 128
        };

        byte[] key = new byte[16];

        byte[] original = new byte[17];

        new Random(42).NextBytes(original);

        using var input = new MemoryStream(original);
        using var output = new MemoryStream();

        await CipherContext.EncryptPayloadAsync(
            input,
            output,
            options,
            key,
            Array.Empty<byte>(),
            original.Length);

        byte[] padded = new byte[32];

        original.CopyTo(padded, 0);

        padded.AsSpan(17).Fill(15);

        var cipher = CipherFactory.Create(
            CipherAlgorithm.RC6);

        cipher.SetKey(key);

        byte[] expected = new byte[32];

        cipher.EncryptBlock(
            padded.AsSpan(0, 16),
            expected.AsSpan(0, 16));

        cipher.EncryptBlock(
            padded.AsSpan(16, 16),
            expected.AsSpan(16, 16));

        Assert.Equal(
            expected,
            output.ToArray());
    }

    private sealed class ShortReadStream : Stream
    {
        private readonly MemoryStream _inner;

        public ShortReadStream(byte[] data)
        {
            _inner = new MemoryStream(data);
        }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length =>
            throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();

            set => throw new NotSupportedException();
        }

        public override int Read(
            byte[] buffer,
            int offset,
            int count)
        {
            return _inner.Read(
                buffer,
                offset,
                Math.Min(count, 7));
        }

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            int count = Math.Min(
                buffer.Length, 7);

            return _inner.ReadAsync(
                buffer[..count],
                cancellationToken);
        }

        public override void Flush()
        {
        }

        public override long Seek(
            long offset,
            SeekOrigin origin)
        {
            throw new NotSupportedException();
        }

        public override void SetLength(long value)
        {
            throw new NotSupportedException();
        }

        public override void Write(
            byte[] buffer,
            int offset,
            int count)
        {
            throw new NotSupportedException();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}