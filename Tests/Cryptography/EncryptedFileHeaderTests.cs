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
    public void SerializeParseRoundTrip(
        CipherMode mode,
        PaddingMode padding)
    {
        var options = new CipherOptions
        {
            Algorithm = CipherAlgorithm.LOKI97,
            Mode = mode,
            Padding = padding,
            KeySize = 192
        };

        byte[] iv = mode == CipherMode.ECB
            ? Array.Empty<byte>()
            : new byte[16];

        new Random(42).NextBytes(iv);

        var header = new EncryptedFileHeader(
            options, 123456, iv);

        byte[] serialized = header.Serialize();

        Assert.Equal(33, serialized.Length);

        var restored =
            EncryptedFileHeader.Parse(serialized);

        Assert.Equal(
            options.Algorithm,
            restored.Options.Algorithm);

        Assert.Equal(
            options.Mode,
            restored.Options.Mode);

        Assert.Equal(
            options.Padding,
            restored.Options.Padding);

        Assert.Equal(
            options.KeySize,
            restored.Options.KeySize);

        Assert.Equal(
            123456L,
            restored.OriginalLength);

        Assert.Equal(iv, restored.Iv.ToArray());
    }

    [Fact]
    public void HeaderMatchesExpectedBinaryFormat()
    {
        var options = new CipherOptions
        {
            Algorithm = CipherAlgorithm.RC6,
            Mode = CipherMode.CBC,
            Padding = PaddingMode.PKCS7,
            KeySize = 256
        };

        var header = new EncryptedFileHeader(
            options, 1024, new byte[16]);

        byte[] expected = Convert.FromHexString(
            "43524357" +
            "01" +
            "01" +
            "02" +
            "02" +
            "20" +
            "0000000000000400" +
            "00000000000000000000000000000000");

        Assert.Equal(expected, header.Serialize());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(32)]
    [InlineData(34)]
    public void InvalidHeaderSizeThrowsException(
        int size)
    {
        Assert.Throws<InvalidDataException>(
            () => EncryptedFileHeader.Parse(
                new byte[size]));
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
    public void InvalidHeaderFieldThrowsException(
        int offset,
        int value)
    {
        var header = new EncryptedFileHeader(
            new CipherOptions(),
            100,
            new byte[16]);

        byte[] bytes = header.Serialize();

        bytes[offset] = (byte)value;

        Assert.Throws<InvalidDataException>(
            () => EncryptedFileHeader.Parse(bytes));
    }

    [Fact]
    public void EcbRejectsNonZeroIvField()
    {
        var options = new CipherOptions
        {
            Mode = CipherMode.ECB
        };

        var header = new EncryptedFileHeader(
            options,
            100,
            Array.Empty<byte>());

        byte[] bytes = header.Serialize();

        bytes[17] = 1;

        Assert.Throws<InvalidDataException>(
            () => EncryptedFileHeader.Parse(bytes));
    }

    [Fact]
    public void EmptyFileIsSupported()
    {
        var header = new EncryptedFileHeader(
            new CipherOptions(),
            0,
            new byte[16]);

        var restored = EncryptedFileHeader.Parse(
            header.Serialize());

        Assert.Equal(0L, restored.OriginalLength);
    }

    [Fact]
    public void LargeFileSizeIsPreserved()
    {
        const long length = 10L * 1024 * 1024 * 1024;

        var header = new EncryptedFileHeader(
            new CipherOptions(),
            length,
            new byte[16]);

        var restored = EncryptedFileHeader.Parse(
            header.Serialize());

        Assert.Equal(length, restored.OriginalLength);
    }

    [Theory]
    [InlineData(128)]
    [InlineData(192)]
    [InlineData(256)]
    public void KeySizeIsPreserved(int keySize)
    {
        var options = new CipherOptions
        {
            KeySize = keySize
        };

        var header = new EncryptedFileHeader(
            options,
            100,
            new byte[16]);

        var restored = EncryptedFileHeader.Parse(
            header.Serialize());

        Assert.Equal(
            keySize,
            restored.Options.KeySize);
    }

    [Fact]
    public void IvIsCopied()
    {
        byte[] iv = new byte[16];

        var header = new EncryptedFileHeader(
            new CipherOptions(),
            100,
            iv);

        iv[0] = 255;

        Assert.Equal(
            (byte)0,
            header.Iv.Span[0]);
    }
}