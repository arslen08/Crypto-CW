using Cryptography.Common;
using Cryptography.Interfaces;
using Cryptography.Algorithms.RC6;
using Cryptography.Algorithms.LOKI97;
using Cryptography.Modes;
using Cryptography.Padding;

namespace Tests.Cryptography;

public sealed class CipherConfigurationTests
{
    [Theory]
    [InlineData(CipherAlgorithm.RC6, typeof(Rc6))]
    [InlineData(CipherAlgorithm.LOKI97, typeof(Loki97))]
    public void CipherFactoryCreatesCorrectAlgorithm(
        CipherAlgorithm algorithm,
        Type expectedType)
    {
        ISymmetricCipher cipher =
            CipherFactory.Create(algorithm);

        Assert.IsType(expectedType, cipher);

        Assert.Equal(16, cipher.BlockSize);
    }

    [Theory]
    [InlineData(CipherMode.ECB, typeof(EcbMode), true)]
    [InlineData(CipherMode.CBC, typeof(CbcMode), true)]
    [InlineData(CipherMode.CFB, typeof(CfbMode), false)]
    [InlineData(CipherMode.OFB, typeof(OfbMode), false)]
    [InlineData(CipherMode.CTR, typeof(CtrMode), false)]
    public void ModeFactoryCreatesCorrectMode(
        CipherMode mode,
        Type expectedType,
        bool requiresPadding)
    {
        ISymmetricCipher cipher =
            CipherFactory.Create(CipherAlgorithm.RC6);

        cipher.SetKey(new byte[16]);

        byte[] iv = mode == CipherMode.ECB
            ? Array.Empty<byte>()
            : new byte[16];

        ICipherMode result = ModeFactory.Create(
            mode, cipher, iv, true);

        Assert.IsType(expectedType, result);

        Assert.Equal(16, result.BlockSize);

        Assert.Equal(
            requiresPadding,
            result.RequiresPadding);
    }

    [Theory]
    [InlineData(PaddingMode.None, null)]
    [InlineData(PaddingMode.Zero, typeof(ZeroPadding))]
    [InlineData(PaddingMode.PKCS7, typeof(Pkcs7Padding))]
    [InlineData(PaddingMode.ANSI_X923, typeof(AnsiX923Padding))]
    [InlineData(PaddingMode.ISO10126, typeof(Iso10126Padding))]
    public void PaddingFactoryCreatesCorrectPadding(
        PaddingMode padding,
        Type? expectedType)
    {
        IPadding? result =
            PaddingFactory.Create(padding);

        if (expectedType is null)
        {
            Assert.Null(result);
        }
        else
        {
            Assert.IsType(expectedType, result);
        }
    }

    [Fact]
    public void AllParameterCombinationsAreValidated()
    {
        int validCount = 0;
        int invalidCount = 0;

        foreach (CipherAlgorithm algorithm
                 in Enum.GetValues<CipherAlgorithm>())
        {
            foreach (CipherMode mode
                     in Enum.GetValues<CipherMode>())
            {
                foreach (PaddingMode padding
                         in Enum.GetValues<PaddingMode>())
                {
                    foreach (int keySize
                             in new[] { 128, 192, 256 })
                    {
                        var options = new CipherOptions
                        {
                            Algorithm = algorithm,
                            Mode = mode,
                            Padding = padding,
                            KeySize = keySize
                        };

                        bool valid =
                            mode is CipherMode.ECB
                                or CipherMode.CBC
                                ? padding != PaddingMode.None
                                : padding == PaddingMode.None;

                        if (valid)
                        {
                            options.ValidateKey(
                                new byte[keySize / 8]);

                            validCount++;
                        }
                        else
                        {
                            Assert.Throws<ArgumentException>(
                                () => options.Validate());

                            invalidCount++;
                        }
                    }
                }
            }
        }

        Assert.Equal(66, validCount);

        Assert.Equal(84, invalidCount);
    }

    [Theory]
    [InlineData(
        (CipherAlgorithm)255,
        CipherMode.CBC,
        PaddingMode.PKCS7,
        256)]

    [InlineData(
        CipherAlgorithm.RC6,
        (CipherMode)255,
        PaddingMode.PKCS7,
        256)]

    [InlineData(
        CipherAlgorithm.RC6,
        CipherMode.CBC,
        (PaddingMode)255,
        256)]

    [InlineData(
        CipherAlgorithm.RC6,
        CipherMode.CBC,
        PaddingMode.PKCS7,
        512)]

    public void InvalidOptionsThrowException(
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

        Assert.Throws<ArgumentOutOfRangeException>(
            () => options.Validate());
    }

    [Fact]
    public void FactoriesRejectUnknownValues()
    {
        ISymmetricCipher cipher = new Rc6();

        cipher.SetKey(new byte[16]);

        Assert.Throws<ArgumentOutOfRangeException>(
            () => CipherFactory.Create(
                (CipherAlgorithm)255));

        Assert.Throws<ArgumentOutOfRangeException>(
            () => ModeFactory.Create(
                (CipherMode)255,
                cipher,
                new byte[16],
                true));

        Assert.Throws<ArgumentOutOfRangeException>(
            () => PaddingFactory.Create(
                (PaddingMode)255));
    }

    [Fact]
    public void ModeFactoryRejectsInvalidIv()
    {
        ISymmetricCipher cipher = new Rc6();

        cipher.SetKey(new byte[16]);

        Assert.Throws<ArgumentException>(
            () => ModeFactory.Create(
                CipherMode.ECB,
                cipher,
                new byte[16],
                true));

        foreach (CipherMode mode in new[]
        {
            CipherMode.CBC,
            CipherMode.CFB,
            CipherMode.OFB,
            CipherMode.CTR
        })
        {
            Assert.Throws<ArgumentException>(
                () => ModeFactory.Create(
                    mode,
                    cipher,
                    new byte[15],
                    true));
        }
    }

    [Fact]
    public void KeyLengthMustMatchOptions()
    {
        foreach (int keySize in new[] { 128, 192, 256 })
        {
            var options = new CipherOptions
            {
                KeySize = keySize
            };

            int keyLength = keySize / 8;

            options.ValidateKey(new byte[keyLength]);

            Assert.Throws<ArgumentException>(
                () => options.ValidateKey(
                    new byte[keyLength - 1]));

            Assert.Throws<ArgumentException>(
                () => options.ValidateKey(
                    new byte[keyLength + 1]));
        }
    }
}