using Cryptography.Algorithms.LOKI97;

namespace Tests.Cryptography;

public sealed class Loki97Tests
{
    [Theory]

    [InlineData(
        "000102030405060708090A0B0C0D0E0F",
        "000102030405060708090A0B0C0D0E0F",
        "F65CF3B53C5C7D3A44E4190CB2057622")]

    [InlineData(
        "000102030405060708090A0B0C0D0E0F" +
        "1011121314151617",
        "000102030405060708090A0B0C0D0E0F",
        "5EE6B9460D539E8D63C6D47DA2AAE2B4")]

    [InlineData(
        "000102030405060708090A0B0C0D0E0F" +
        "101112131415161718191A1B1C1D1E1F",
        "000102030405060708090A0B0C0D0E0F",
        "75080E359F10FE640144B35C57128DAD")]

    public void KnownAnswerTest(
        string keyHex,
        string plaintextHex,
        string ciphertextHex)
    {
        byte[] key = Convert.FromHexString(keyHex);

        byte[] plaintext = Convert.FromHexString(
            plaintextHex);

        byte[] expectedCiphertext = Convert.FromHexString(
            ciphertextHex);

        var cipher = new Loki97();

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
        var cipher = new Loki97();

        byte[] key = new byte[keySize];
        byte[] plaintext = new byte[cipher.BlockSize];
        byte[] encrypted = new byte[cipher.BlockSize];
        byte[] decrypted = new byte[cipher.BlockSize];

        var random = new Random(42);

        for (int i = 0; i < 100; i++)
        {
            random.NextBytes(key);
            random.NextBytes(plaintext);

            cipher.SetKey(key);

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
        var cipher = new Loki97();

        Assert.Throws<ArgumentException>(
            () => cipher.SetKey(new byte[keySize]));
    }

    [Fact]
    public void OperationsWithoutKeyThrowException()
    {
        var cipher = new Loki97();

        Assert.Throws<InvalidOperationException>(
            () => cipher.EncryptBlock(
                new byte[16], new byte[16]));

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
        var cipher = new Loki97();

        cipher.SetKey(new byte[16]);

        Assert.Throws<ArgumentException>(
            () => cipher.EncryptBlock(
                new byte[size], new byte[16]));

        Assert.Throws<ArgumentException>(
            () => cipher.DecryptBlock(
                new byte[size], new byte[16]));
    }

    [Fact]
    public void InsufficientOutputBufferThrowsException()
    {
        var cipher = new Loki97();

        cipher.SetKey(new byte[16]);

        Assert.Throws<ArgumentException>(
            () => cipher.EncryptBlock(
                new byte[16], new byte[15]));

        Assert.Throws<ArgumentException>(
            () => cipher.DecryptBlock(
                new byte[16], new byte[15]));
    }

    [Fact]
    public void InPlaceEncryptionAndDecryptionWorks()
    {
        var cipher = new Loki97();

        cipher.SetKey(new byte[32]);

        byte[] original = Convert.FromHexString(
            "000102030405060708090A0B0C0D0E0F");

        byte[] buffer = (byte[])original.Clone();

        cipher.EncryptBlock(buffer, buffer);
        cipher.DecryptBlock(buffer, buffer);

        Assert.Equal(original, buffer);
    }

    [Fact]
    public void ChangingKeyUpdatesEncryption()
    {
        var cipher = new Loki97();

        byte[] firstKey = new byte[16];

        byte[] secondKey = new byte[32];
        Array.Fill(secondKey, (byte)0xFF);

        byte[] plaintext = new byte[16];

        byte[] firstCiphertext = new byte[16];
        byte[] secondCiphertext = new byte[16];
        byte[] restoredCiphertext = new byte[16];

        cipher.SetKey(firstKey);

        cipher.EncryptBlock(
            plaintext, firstCiphertext);

        cipher.SetKey(secondKey);

        cipher.EncryptBlock(
            plaintext, secondCiphertext);

        Assert.False(
            firstCiphertext.AsSpan()
                .SequenceEqual(secondCiphertext));

        cipher.SetKey(firstKey);

        cipher.EncryptBlock(
            plaintext, restoredCiphertext);

        Assert.Equal(
            firstCiphertext, restoredCiphertext);
    }
}