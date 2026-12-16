using Cryptography.Common;

namespace Tests.Cryptography;

public sealed class EncryptedFileHeaderTests
{
    [Theory]
    [InlineData(CipherMode.ECB, PaddingMode.PKCS7)]
    [InlineData(CipherMode.CBC, PaddingMode.Zero)]
    [InlineData(CipherMode.CFB, PaddingMode.None)]
    [InlineData(CipherMode.OFB, PaddingMode.None)]
    [InlineData(CipherMode.CTR, PaddingMode.None)]
    public void SerializeParseRoundTrip(CipherMode mode, PaddingMode padding)
    {
        var options = new CipherOptions
        {
            Algorithm = CipherAlgorithm.LOKI97,
            Mode = mode,
            Padding = padding,
            KeySize = 192
        };

        byte[] iv = mode == CipherMode.ECB ? Array.Empty<byte>() : new byte[16];
        byte[] salt = new byte[16];
        var random = new Random(42);
        random.NextBytes(iv);
        random.NextBytes(salt);

        var header = new EncryptedFileHeader(options, 123456, iv, salt);
        byte[] bytes = header.Serialize();
        Assert.Equal(49, bytes.Length);

        var restored = EncryptedFileHeader.Parse(bytes);
        Assert.Equal(options.Algorithm, restored.Options.Algorithm);
        Assert.Equal(options.Mode, restored.Options.Mode);
        Assert.Equal(options.Padding, restored.Options.Padding);
        Assert.Equal(options.KeySize, restored.Options.KeySize);
        Assert.Equal(123456L, restored.OriginalLength);
        Assert.Equal(iv, restored.Iv.ToArray());
        Assert.Equal(salt, restored.Salt.ToArray());
    }

    [Fact]
    public void HeaderMatchesExpectedBinaryFormat()
    {
        byte[] salt = Convert.FromHexString("101112131415161718191A1B1C1D1E1F");
        var header = new EncryptedFileHeader(
            new CipherOptions(), 1024, new byte[16], salt);

        byte[] expected = Convert.FromHexString(
            "43524357" + "02" + "01" + "02" + "02" + "20" +
            "0000000000000400" +
            "00000000000000000000000000000000" +
            "101112131415161718191A1B1C1D1E1F");

        Assert.Equal(expected, header.Serialize());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(48)]
    [InlineData(50)]
    public void InvalidHeaderSizeThrowsException(int size)
    {
        Assert.Throws<InvalidDataException>(
            () => EncryptedFileHeader.Parse(new byte[size]));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(4, 255)]
    [InlineData(5, 255)]
    [InlineData(6, 255)]
    [InlineData(7, 255)]
    [InlineData(7, 0)]
    [InlineData(8, 15)]
    [InlineData(9, 255)]
    public void InvalidHeaderFieldThrowsException(int offset, int value)
    {
        var header = new EncryptedFileHeader(
            new CipherOptions(), 100, new byte[16], new byte[16]);

        byte[] bytes = header.Serialize();
        bytes[offset] = (byte)value;
        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.Parse(bytes));
    }

    [Fact]
    public void EcbRejectsNonZeroIvField()
    {
        var options = new CipherOptions { Mode = CipherMode.ECB };
        var header = new EncryptedFileHeader(
            options, 100, Array.Empty<byte>(), new byte[16]);

        byte[] bytes = header.Serialize();
        bytes[17] = 1;
        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.Parse(bytes));
    }

    [Fact]
    public void EmptyFileIsSupported()
    {
        var header = new EncryptedFileHeader(
            new CipherOptions(), 0, new byte[16], new byte[16]);
        Assert.Equal(0L, EncryptedFileHeader.Parse(header.Serialize()).OriginalLength);
    }

    [Fact]
    public void LargeFileSizeIsPreserved()
    {
        const long length = 10L * 1024 * 1024 * 1024;
        var header = new EncryptedFileHeader(
            new CipherOptions(), length, new byte[16], new byte[16]);

        Assert.Equal(length, EncryptedFileHeader.Parse(header.Serialize()).OriginalLength);
    }

    [Theory]
    [InlineData(128)]
    [InlineData(192)]
    [InlineData(256)]
    public void KeySizeIsPreserved(int keySize)
    {
        var header = new EncryptedFileHeader(
            new CipherOptions { KeySize = keySize }, 100, new byte[16], new byte[16]);

        Assert.Equal(keySize, EncryptedFileHeader.Parse(header.Serialize()).Options.KeySize);
    }

    [Fact]
    public void IvAndSaltAreCopied()
    {
        byte[] iv = new byte[16];
        byte[] salt = new byte[16];
        var header = new EncryptedFileHeader(new CipherOptions(), 100, iv, salt);
        iv[0] = salt[0] = 255;

        Assert.Equal((byte)0, header.Iv.Span[0]);
        Assert.Equal((byte)0, header.Salt.Span[0]);
    }

    [Fact]
    public void InvalidSaltLengthIsRejected()
    {
        Assert.Throws<ArgumentException>(() => new EncryptedFileHeader(
            new CipherOptions(), 100, new byte[16], new byte[15]));
    }

    [Fact]
    public void VersionOneIsRejected()
    {
        var header = new EncryptedFileHeader(
            new CipherOptions(), 100, new byte[16], new byte[16]);

        byte[] bytes = header.Serialize();
        bytes[4] = 1;
        Assert.Throws<InvalidDataException>(() => EncryptedFileHeader.Parse(bytes));
    }

    [Fact]
    public void ContainerLengthOverflowIsRejected()
    {
        var options = new CipherOptions
        {
            Mode = CipherMode.CTR, Padding = PaddingMode.None
        };

        Assert.Throws<ArgumentOutOfRangeException>(() => new EncryptedFileHeader(
            options, long.MaxValue, new byte[16], new byte[16]));
    }
}