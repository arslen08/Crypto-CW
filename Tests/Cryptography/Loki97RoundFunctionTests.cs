using Cryptography.Algorithms.LOKI97;

namespace Tests.Cryptography;

public sealed class Loki97RoundFunctionTests
{
    private static byte Substitute(int degree, int value)
    {
        return degree switch
        {
            13 => Loki97SBoxes.S1(value),
            11 => Loki97SBoxes.S2(value),

            _ => throw new ArgumentException(
                "Неизвестный S-блок.")
        };
    }

    [Theory]
    [InlineData(13, 0x0000, 0x27)]
    [InlineData(13, 0x0001, 0xA3)]
    [InlineData(13, 0x0123, 0x56)]
    [InlineData(13, 0x1FFE, 0x01)]
    [InlineData(13, 0x1FFF, 0x00)]

    [InlineData(11, 0x0000, 0x2D)]
    [InlineData(11, 0x0001, 0x6F)]
    [InlineData(11, 0x0123, 0xCD)]
    [InlineData(11, 0x07FE, 0x01)]
    [InlineData(11, 0x07FF, 0x00)]
    public void SBoxProducesExpectedResult(
        int degree,
        int input,
        int expected)
    {
        byte actual = Substitute(degree, input);

        Assert.Equal((byte)expected, actual);
    }

    [Theory]
    [InlineData(13)]
    [InlineData(11)]
    public void SBoxOutputIsUniformlyDistributed(int degree)
    {
        int size = 1 << degree;

        int[] frequencies = new int[256];

        for (int x = 0; x < size; x++)
        {
            byte result = Substitute(degree, x);

            frequencies[result]++;
        }

        int expectedFrequency = size / 256;

        foreach (int frequency in frequencies)
        {
            Assert.Equal(expectedFrequency, frequency);
        }
    }

    [Theory]
    [InlineData(13)]
    [InlineData(11)]
    public void SBoxRejectsInvalidInput(int degree)
    {
        int size = 1 << degree;

        Assert.Throws<ArgumentOutOfRangeException>(
            () => Substitute(degree, -1));

        Assert.Throws<ArgumentOutOfRangeException>(
            () => Substitute(degree, size));
    }

    [Theory]

    [InlineData(
        0x9E3779B97F4A7C15UL,
        0x0000000000000000UL,
        0xA6ACC1AD4F7D648EUL)]

    [InlineData(
        0xBE599DDFA774A843UL,
        0x1011121314151617UL,
        0xECB92313412EFF0DUL)]

    [InlineData(
        0x3938269657D6074BUL,
        0x18191A1B1C1D1E1FUL,
        0x5125D36EE81B803CUL)]

    [InlineData(
        0x4BEC60AD7E132091UL,
        0xECB82110452BF90AUL,
        0x0A9F4A0BB240059BUL)]

    [InlineData(
        0x8024600EE8AAFCEAUL,
        0x592CD965E4168E33UL,
        0x9EFA3C25A7A22D83UL)]

    [InlineData(
        0xF4C12B1B51390719UL,
        0x592CD965E4168E33UL,
        0x64CA9BCBCF12F637UL)]

    [InlineData(
        0xEBAEC00786D723CCUL,
        0xAD6DFD04A887509BUL,
        0x6D33DF8143F5180DUL)]

    public void RoundFunctionKnownAnswerTest(
        ulong a,
        ulong b,
        ulong expected)
    {
        ulong actual =
            Loki97RoundFunction.Transform(a, b);

        Assert.Equal(expected, actual);
    }
}