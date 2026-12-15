using Cryptography.Algorithms.RC6;

namespace Tests.Cryptography;

public sealed class Rc6Tests
{
    [Theory]

    [InlineData(
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "8FC3A53656B1F778C129DF4E9848A41E")]

    [InlineData(
        "0123456789ABCDEF0112233445566778",
        "02132435465768798A9BACBDCEDFE0F1",
        "524E192F4715C6231F51F6367EA43F18")]

    [InlineData(
        "000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000",
        "6CD61BCB190B30384E8A3F168690AE82")]

    [InlineData(
        "0123456789ABCDEF0112233445566778899AABBCCDDEEFF0",
        "02132435465768798A9BACBDCEDFE0F1",
        "688329D019E505041E52E92AF95291D4")]

    [InlineData(
        "00000000000000000000000000000000" +
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "8F5FBD0510D15FA893FA3FDA6E857EC2")]

    [InlineData(
        "0123456789ABCDEF0112233445566778" +
        "899AABBCCDDEEFF01032547698BADCFE",
        "02132435465768798A9BACBDCEDFE0F1",
        "C8241816F0D7E48920AD16A1674E5D48")]

    public void KnownAnswerTest(
        string keyHex,
        string plaintextHex,
        string ciphertextHex)
    {
        byte[] key = Convert.FromHexString(keyHex);

        byte[] plaintext = Convert.FromHexString(plaintextHex);

        byte[] expectedCiphertext =
            Convert.FromHexString(ciphertextHex);

        var cipher = new Rc6();

        cipher.SetKey(key);

        byte[] encrypted = new byte[cipher.BlockSize];

        cipher.EncryptBlock(plaintext, encrypted);

        Assert.Equal(expectedCiphertext, encrypted);

        byte[] decrypted = new byte[cipher.BlockSize];

        cipher.DecryptBlock(expectedCiphertext, decrypted);

        Assert.Equal(plaintext, decrypted);
    }

    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void EncryptDecryptRoundTrip(int keySize)
    {
        var cipher = new Rc6();

        byte[] key = new byte[keySize];
        byte[] plaintext = new byte[cipher.BlockSize];

        var random = new Random(42);

        for (int i = 0; i < 100; i++)
        {
            random.NextBytes(key);
            random.NextBytes(plaintext);

            cipher.SetKey(key);

            byte[] encrypted = new byte[cipher.BlockSize];
            byte[] decrypted = new byte[cipher.BlockSize];

            cipher.EncryptBlock(plaintext, encrypted);
            cipher.DecryptBlock(encrypted, decrypted);

            Assert.Equal(plaintext, decrypted);
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(33)]
    public void InvalidKeySizeThrowsException(int keySize)
    {
        var cipher = new Rc6();

        Assert.Throws<ArgumentException>(
            () => cipher.SetKey(new byte[keySize]));
    }

    [Fact]
    public void EncryptWithoutKeyThrowsException()
    {
        var cipher = new Rc6();

        Assert.Throws<InvalidOperationException>(
            () => cipher.EncryptBlock(
                new byte[16], new byte[16]));
    }

    [Fact]
    public void DecryptWithoutKeyThrowsException()
    {
        var cipher = new Rc6();

        Assert.Throws<InvalidOperationException>(
            () => cipher.DecryptBlock(
                new byte[16], new byte[16]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    public void InvalidInputBlockSizeThrowsException(int size)
    {
        var cipher = new Rc6();

        cipher.SetKey(new byte[16]);

        Assert.Throws<ArgumentException>(
            () => cipher.EncryptBlock(
                new byte[size], new byte[16]));
    }

    [Fact]
    public void InsufficientOutputBufferThrowsException()
    {
        var cipher = new Rc6();

        cipher.SetKey(new byte[16]);

        Assert.Throws<ArgumentException>(
            () => cipher.EncryptBlock(
                new byte[16], new byte[15]));
    }

    [Fact]
    public void InPlaceEncryptionAndDecryptionWorks()
    {
        var cipher = new Rc6();

        cipher.SetKey(new byte[16]);

        byte[] original =
            Convert.FromHexString(
                "000102030405060708090A0B0C0D0E0F");

        byte[] buffer = (byte[])original.Clone();

        cipher.EncryptBlock(buffer, buffer);
        cipher.DecryptBlock(buffer, buffer);

        Assert.Equal(original, buffer);
    }
}