using System.Security.Cryptography;
using Cryptography.Interfaces;
using Cryptography.Algorithms.RC6;
using Cryptography.Algorithms.LOKI97;
using Cryptography.Modes;
namespace Tests.Cryptography;

public sealed class CipherModeTests
{
    private const string KeyHex =
        "2B7E151628AED2A6ABF7158809CF4F3C";

    private const string IvHex =
        "000102030405060708090A0B0C0D0E0F";

    private const string CounterHex =
        "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF";

    private const string PlaintextHex =
        "6BC1BEE22E409F96E93D7E117393172A" +
        "AE2D8A571E03AC9C9EB76FAC45AF8E51" +
        "30C81C46A35CE411E5FBC1191A0A52EF" +
        "F69F2445DF4F9B17AD2B417BE66C3710";

    private static ICipherMode CreateMode(
        string name,
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> iv,
        bool encrypting)
    {
        return name switch
        {
            "ECB" => new EcbMode(cipher, encrypting),
            "CBC" => new CbcMode(cipher, iv, encrypting),
            "CFB" => new CfbMode(cipher, iv, encrypting),
            "OFB" => new OfbMode(cipher, iv),
            "CTR" => new CtrMode(cipher, iv),

            _ => throw new ArgumentException(
                "Неизвестный режим.")
        };
    }

    private static void Process(
        ICipherMode mode,
        byte[] input,
        byte[] output)
    {
        for (int offset = 0;
             offset < input.Length;
             offset += mode.BlockSize)
        {
            int length = Math.Min(
                mode.BlockSize,
                input.Length - offset);

            mode.TransformBlock(
                input.AsSpan(offset, length),
                output.AsSpan(offset, length));
        }
    }

    private sealed class AesTestCipher :
        ISymmetricCipher, IDisposable
    {
        private readonly Aes _aes = Aes.Create();

        public int BlockSize => 16;

        public void SetKey(ReadOnlySpan<byte> key)
        {
            _aes.Key = key.ToArray();
        }

        public void EncryptBlock(
            ReadOnlySpan<byte> input,
            Span<byte> output)
        {
            _aes.EncryptEcb(
                input, output, PaddingMode.None);
        }

        public void DecryptBlock(
            ReadOnlySpan<byte> input,
            Span<byte> output)
        {
            _aes.DecryptEcb(
                input, output, PaddingMode.None);
        }

        public void Dispose()
        {
            _aes.Dispose();
        }
    }

    [Theory]

    [InlineData(
        "ECB",
        "3AD77BB40D7A3660A89ECAF32466EF97" +
        "F5D3D58503B9699DE785895A96FDBAAF" +
        "43B1CD7F598ECE23881B00E3ED030688" +
        "7B0C785E27E8AD3F8223207104725DD4")]

    [InlineData(
        "CBC",
        "7649ABAC8119B246CEE98E9B12E9197D" +
        "5086CB9B507219EE95DB113A917678B2" +
        "73BED6B8E3C1743B7116E69E22229516" +
        "3FF1CAA1681FAC09120ECA307586E1A7")]

    [InlineData(
        "CFB",
        "3B3FD92EB72DAD20333449F8E83CFB4A" +
        "C8A64537A0B3A93FCDE3CDAD9F1CE58B" +
        "26751F67A3CBB140B1808CF187A4F4DF" +
        "C04B05357C5D1C0EEAC4C66F9FF7F2E6")]

    [InlineData(
        "OFB",
        "3B3FD92EB72DAD20333449F8E83CFB4A" +
        "7789508D16918F03F53C52DAC54ED825" +
        "9740051E9C5FECF64344F7A82260EDCC" +
        "304C6528F659C77866A510D9C1D6AE5E")]

    [InlineData(
        "CTR",
        "874D6191B620E3261BEF6864990DB6CE" +
        "9806F66B7970FDFF8617187BB9FFFDFF" +
        "5AE4DF3EDBD5D35E5B4F09020DB03EAB" +
        "1E031DDA2FBE03D1792170A0F3009CEE")]

    public void KnownAnswerTest(
        string modeName,
        string expectedHex)
    {
        using var cipher = new AesTestCipher();

        cipher.SetKey(Convert.FromHexString(KeyHex));

        byte[] iv = Convert.FromHexString(
            modeName == "CTR" ? CounterHex : IvHex);

        byte[] plaintext =
            Convert.FromHexString(PlaintextHex);

        byte[] expected =
            Convert.FromHexString(expectedHex);

        ICipherMode encryptor =
            CreateMode(modeName, cipher, iv, true);

        ICipherMode decryptor =
            CreateMode(modeName, cipher, iv, false);

        byte[] encrypted = new byte[plaintext.Length];

        Process(encryptor, plaintext, encrypted);

        Assert.Equal(expected, encrypted);

        byte[] decrypted = new byte[plaintext.Length];

        Process(decryptor, expected, decrypted);

        Assert.Equal(plaintext, decrypted);

        if (!encryptor.RequiresPadding)
        {
            byte[] partial = plaintext[..37];

            byte[] partialEncrypted = new byte[37];

            Process(
                CreateMode(modeName, cipher, iv, true),
                partial,
                partialEncrypted);

            Assert.Equal(expected[..37], partialEncrypted);

            byte[] partialDecrypted = new byte[37];

            Process(
                CreateMode(modeName, cipher, iv, false),
                partialEncrypted,
                partialDecrypted);

            Assert.Equal(partial, partialDecrypted);
        }
    }

    [Theory]
    [InlineData("RC6", "ECB")]
    [InlineData("RC6", "CBC")]
    [InlineData("RC6", "CFB")]
    [InlineData("RC6", "OFB")]
    [InlineData("RC6", "CTR")]
    [InlineData("LOKI97", "ECB")]
    [InlineData("LOKI97", "CBC")]
    [InlineData("LOKI97", "CFB")]
    [InlineData("LOKI97", "OFB")]
    [InlineData("LOKI97", "CTR")]

    public void EncryptDecryptRoundTrip(
        string algorithm,
        string modeName)
    {
        ISymmetricCipher cipher = algorithm switch
        {
            "RC6" => new Rc6(),
            "LOKI97" => new Loki97(),

            _ => throw new ArgumentException(
                "Неизвестный алгоритм.")
        };

        var random = new Random(42);

        foreach (int keySize in new[] { 16, 24, 32 })
        {
            byte[] key = new byte[keySize];
            byte[] iv = new byte[16];

            random.NextBytes(key);
            random.NextBytes(iv);

            cipher.SetKey(key);

            bool requiresPadding =
                modeName is "ECB" or "CBC";

            int[] lengths = requiresPadding
                ? new[] { 0, 16, 32, 64, 256 }
                : new[] { 0, 1, 15, 16, 17, 31,
                          32, 37, 64, 257 };

            foreach (int length in lengths)
            {
                byte[] original = new byte[length];

                random.NextBytes(original);

                byte[] buffer = (byte[])original.Clone();

                ICipherMode encryptor =
                    CreateMode(modeName, cipher, iv, true);

                ICipherMode decryptor =
                    CreateMode(modeName, cipher, iv, false);

                Process(encryptor, buffer, buffer);
                Process(decryptor, buffer, buffer);

                Assert.Equal(original, buffer);
            }
        }
    }

    [Theory]
    [InlineData("ECB")]
    [InlineData("CBC")]
    [InlineData("CFB")]
    [InlineData("OFB")]
    [InlineData("CTR")]
    public void InvalidBlockArgumentsThrowException(
        string modeName)
    {
        var cipher = new Rc6();

        cipher.SetKey(new byte[16]);

        ICipherMode mode = CreateMode(
            modeName, cipher, new byte[16], true);

        Assert.Throws<ArgumentException>(
            () => mode.TransformBlock(
                new byte[17], new byte[17]));

        Assert.Throws<ArgumentException>(
            () => mode.TransformBlock(
                Array.Empty<byte>(), new byte[16]));

        Assert.Throws<ArgumentException>(
            () => mode.TransformBlock(
                new byte[16], new byte[15]));

        if (mode.RequiresPadding)
        {
            Assert.Throws<ArgumentException>(
                () => mode.TransformBlock(
                    new byte[15], new byte[15]));
        }
    }

    [Theory]
    [InlineData("CBC")]
    [InlineData("CFB")]
    [InlineData("OFB")]
    [InlineData("CTR")]
    public void InvalidIvThrowsException(string modeName)
    {
        var cipher = new Rc6();

        cipher.SetKey(new byte[16]);

        Assert.Throws<ArgumentException>(
            () => CreateMode(
                modeName, cipher, new byte[15], true));

        Assert.Throws<ArgumentException>(
            () => CreateMode(
                modeName, cipher, new byte[17], true));
    }

    [Theory]
    [InlineData("CFB")]
    [InlineData("OFB")]
    [InlineData("CTR")]
    public void PartialBlockMustBeLast(string modeName)
    {
        var cipher = new Rc6();

        cipher.SetKey(new byte[16]);

        ICipherMode mode = CreateMode(
            modeName, cipher, new byte[16], true);

        mode.TransformBlock(
            new byte[5], new byte[5]);

        Assert.Throws<InvalidOperationException>(
            () => mode.TransformBlock(
                new byte[16], new byte[16]));
    }

    [Fact]
    public void CtrPreventsCounterOverflow()
    {
        var cipher = new Rc6();

        cipher.SetKey(new byte[16]);

        byte[] counter = new byte[16];

        Array.Fill(counter, byte.MaxValue);

        var mode = new CtrMode(cipher, counter);

        byte[] actual = new byte[16];
        byte[] expected = new byte[16];

        cipher.EncryptBlock(counter, expected);

        mode.TransformBlock(new byte[16], actual);

        Assert.Equal(expected, actual);

        Assert.All(
            counter,
            value => Assert.Equal(byte.MaxValue, value));

        Assert.Throws<CryptographicException>(
            () => mode.TransformBlock(
                new byte[16], new byte[16]));
    }
}