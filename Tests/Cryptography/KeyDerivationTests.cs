using Cryptography.Common;
namespace Tests.Cryptography;

public sealed class KeyDerivationTests
{
    [Theory]
    [InlineData(128,
        "B6EAD05B6F1971B318F928B9D2C33859",
        "A4703E98DE137A33B1374FB15557FEAA7CABEBEF49612CE6E01C3F4B05BA9CB5")]
    [InlineData(192,
        "18BE0FEF04E38B0DC3150A5BDD782E5948D92A76AD66F503",
        "1F63C0DDA52660817153B1EC555A975CA98E6E592D582BFC811C0C84E905A267")]
    [InlineData(256,
        "1B59B15534100729A2883115814FBA3468CA28075DC6D889EDCB734397C166DA",
        "94F8DE21C9829027747C4338D3CD11DFFEAE09B808B10E12AD1D02869FF1DB90")]
    public void DeriveProducesExpectedKeys(
        int keySize, string encryptionHex, string macHex)
    {
        var options = new CipherOptions { KeySize = keySize };
        byte[] key = Enumerable.Range(0, keySize / 8).Select(i => (byte)i).ToArray();
        byte[] salt = Convert.FromHexString("101112131415161718191A1B1C1D1E1F");

        var (encryptionKey, macKey) = KeyDerivation.Derive(key, salt, options);
        Assert.Equal(keySize / 8, encryptionKey.Length);
        Assert.Equal(32, macKey.Length);
        Assert.Equal(Convert.FromHexString(encryptionHex), encryptionKey);
        Assert.Equal(Convert.FromHexString(macHex), macKey);
    }

    [Fact]
    public void SameInputsProduceSameKeys()
    {
        var options = new CipherOptions();
        byte[] key = new byte[32];
        byte[] salt = new byte[16];

        var first = KeyDerivation.Derive(key, salt, options);
        var second = KeyDerivation.Derive(key, salt, options);

        Assert.Equal(first.EncryptionKey, second.EncryptionKey);
        Assert.Equal(first.MacKey, second.MacKey);
        Assert.False(first.EncryptionKey.AsSpan().SequenceEqual(first.MacKey));
    }

    [Fact]
    public void ChangingSaltOrMasterKeyChangesDerivedKeys()
    {
        var options = new CipherOptions();
        byte[] key = new byte[32];
        byte[] salt = new byte[16];

        var first = KeyDerivation.Derive(key, salt, options);
        salt[0] = 1;
        var second = KeyDerivation.Derive(key, salt, options);
        Assert.False(first.EncryptionKey.AsSpan().SequenceEqual(second.EncryptionKey));
        Assert.False(first.MacKey.AsSpan().SequenceEqual(second.MacKey));

        key[0] = 1;
        var third = KeyDerivation.Derive(key, salt, options);
        Assert.False(second.EncryptionKey.AsSpan().SequenceEqual(third.EncryptionKey));
        Assert.False(second.MacKey.AsSpan().SequenceEqual(third.MacKey));
    }

    [Fact]
    public void GeneratesRandomSalt()
    {
        byte[] first = KeyDerivation.GenerateSalt();
        byte[] second = KeyDerivation.GenerateSalt();
        Assert.Equal(16, first.Length);
        Assert.Equal(16, second.Length);
        Assert.False(first.AsSpan().SequenceEqual(second));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    public void InvalidSaltSizeThrowsException(int saltSize)
    {
        Assert.Throws<ArgumentException>(() => KeyDerivation.Derive(
            new byte[32], new byte[saltSize], new CipherOptions()));
    }

    [Fact]
    public void InvalidMasterKeySizeThrowsException()
    {
        Assert.Throws<ArgumentException>(() => KeyDerivation.Derive(
            new byte[16], new byte[16], new CipherOptions()));
    }
}