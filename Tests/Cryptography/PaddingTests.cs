using System.Security.Cryptography;
using Cryptography.Interfaces;
using Cryptography.Padding;

namespace Tests.Cryptography;

public sealed class PaddingTests
{
    private static IPadding CreatePadding(string name)
    {
        return name switch
        {
            "Zero" => new ZeroPadding(),
            "PKCS7" => new Pkcs7Padding(),
            "ANSI" => new AnsiX923Padding(),
            "ISO" => new Iso10126Padding(),

            _ => throw new ArgumentException(
                "Неизвестная набивка.")
        };
    }

    [Theory]
    [InlineData("Zero", "4142430000000000")]
    [InlineData("PKCS7", "4142430505050505")]
    [InlineData("ANSI", "4142430000000005")]
    public void PaddingProducesExpectedResult(
        string name,
        string expectedHex)
    {
        IPadding padding = CreatePadding(name);

        byte[] data = Convert.FromHexString("414243");

        byte[] output = new byte[8];

        int written = padding.Pad(data, output);

        Assert.Equal(8, written);

        Assert.Equal(
            Convert.FromHexString(expectedHex),
            output);
    }

    [Fact]
    public void Iso10126PreservesDataAndWritesLength()
    {
        var padding = new Iso10126Padding();

        byte[] data = Convert.FromHexString("414243");

        byte[] output = new byte[8];

        int written = padding.Pad(data, output);

        Assert.Equal(8, written);

        Assert.Equal(data, output[..3]);

        Assert.Equal((byte)5, output[^1]);

        Assert.Equal(3, padding.Unpad(output, 3));
    }

    [Theory]
    [InlineData("Zero", false)]
    [InlineData("PKCS7", true)]
    [InlineData("ANSI", true)]
    [InlineData("ISO", true)]
    public void PadUnpadRoundTrip(
        string name,
        bool addsBlockWhenAligned)
    {
        IPadding padding = CreatePadding(name);

        const int blockSize = 16;

        Assert.Equal(
            addsBlockWhenAligned,
            padding.AddsBlockWhenAligned);

        for (int length = 0;
             length < blockSize;
             length++)
        {
            byte[] original = new byte[length];

            for (int i = 0; i < length; i++)
            {
                original[i] = (byte)(i + 1);
            }

            if (length > 0)
            {
                original[^1] = 0;
            }

            byte[] padded = new byte[blockSize];

            Array.Fill(padded, (byte)0xCC);

            int written = padding.Pad(
                original, padded);

            if (length == 0 &&
                !addsBlockWhenAligned)
            {
                Assert.Equal(0, written);

                Assert.All(
                    padded,
                    value => Assert.Equal(
                        (byte)0xCC, value));

                continue;
            }

            Assert.Equal(blockSize, written);

            int restoredLength = padding.Unpad(
                padded, length);

            Assert.Equal(length, restoredLength);

            Assert.Equal(
                original,
                padded[..restoredLength]);
        }
    }

    [Theory]
    [InlineData("Zero")]
    [InlineData("PKCS7")]
    [InlineData("ANSI")]
    [InlineData("ISO")]
    public void InvalidLastPaddingByteThrowsException(
        string name)
    {
        IPadding padding = CreatePadding(name);

        byte[] original = { 0x41, 0x42, 0x43 };

        byte[] padded = new byte[8];

        padding.Pad(original, padded);

        padded[^1] = 0xFF;

        Assert.Throws<CryptographicException>(
            () => padding.Unpad(padded, 3));
    }

    [Theory]
    [InlineData("Zero")]
    [InlineData("PKCS7")]
    [InlineData("ANSI")]
    public void CorruptedPaddingByteThrowsException(
        string name)
    {
        IPadding padding = CreatePadding(name);

        byte[] original = { 0x41, 0x42, 0x43 };

        byte[] padded = new byte[8];

        padding.Pad(original, padded);

        padded[4] = 0xFF;

        Assert.Throws<CryptographicException>(
            () => padding.Unpad(padded, 3));
    }

    [Fact]
    public void Iso10126AcceptsArbitraryPaddingBytes()
    {
        var padding = new Iso10126Padding();

        byte[] block = Convert.FromHexString(
            "414243ABCD123405");

        int length = padding.Unpad(block, 3);

        Assert.Equal(3, length);
    }

    [Theory]
    [InlineData("Zero")]
    [InlineData("PKCS7")]
    [InlineData("ANSI")]
    [InlineData("ISO")]
    public void InvalidArgumentsThrowException(
        string name)
    {
        IPadding padding = CreatePadding(name);

        Assert.Throws<ArgumentException>(
            () => padding.Pad(
                new byte[16], new byte[16]));

        Assert.Throws<ArgumentException>(
            () => padding.Pad(
                new byte[17], new byte[16]));

        Assert.Throws<ArgumentOutOfRangeException>(
            () => padding.Pad(
                Array.Empty<byte>(),
                Array.Empty<byte>()));

        Assert.Throws<ArgumentOutOfRangeException>(
            () => padding.Pad(
                new byte[1], new byte[256]));

        Assert.Throws<CryptographicException>(
            () => padding.Unpad(
                new byte[16], -1));

        Assert.Throws<CryptographicException>(
            () => padding.Unpad(
                new byte[16], 16));
    }
}