using Cryptography.Mathematics;

namespace Tests.Cryptography;

public sealed class GaloisFieldTests
{
    private static GaloisField GetField(int degree)
    {
        return degree switch
        {
            11 => GaloisField.Gf11,
            13 => GaloisField.Gf13,

            _ => throw new ArgumentException(
                "Неподдерживаемое поле.")
        };
    }

    [Theory]
    [InlineData(11, 2048, 0xAA7)]
    [InlineData(13, 8192, 0x2911)]
    public void FieldParametersAreCorrect(
        int degree,
        int order,
        int modulus)
    {
        var field = GetField(degree);

        Assert.Equal(degree, field.Degree);
        Assert.Equal(order, field.Order);
        Assert.Equal(modulus, field.Modulus);
    }

    [Theory]
    [InlineData(11)]
    [InlineData(13)]
    public void AdditionUsesXor(int degree)
    {
        var field = GetField(degree);

        Assert.Equal(0x26, field.Add(0x15, 0x33));
        Assert.Equal(0, field.Add(0x15, 0x15));
        Assert.Equal(0x15, field.Add(0x15, 0));
    }

    [Theory]
    [InlineData(11, 0x400, 0x02, 0x2A7)]
    [InlineData(13, 0x1000, 0x02, 0x911)]
    [InlineData(11, 0x537, 0x2AB, 0x4E5)]
    [InlineData(13, 0x1234, 0x1ABC, 0x20F)]
    public void MultiplicationProducesExpectedResult(
        int degree,
        int a,
        int b,
        int expected)
    {
        var field = GetField(degree);

        Assert.Equal(expected, field.Multiply(a, b));
    }

    [Theory]
    [InlineData(11)]
    [InlineData(13)]
    public void MultiplicationByZeroAndOne(int degree)
    {
        var field = GetField(degree);

        for (int a = 0; a < field.Order; a++)
        {
            Assert.Equal(0, field.Multiply(a, 0));
            Assert.Equal(a, field.Multiply(a, 1));
        }
    }

    [Theory]
    [InlineData(11)]
    [InlineData(13)]
    public void MultiplicationIsCommutative(int degree)
    {
        var field = GetField(degree);
        var random = new Random(42);

        for (int i = 0; i < 1000; i++)
        {
            int a = random.Next(field.Order);
            int b = random.Next(field.Order);

            Assert.Equal(
                field.Multiply(a, b),
                field.Multiply(b, a));
        }
    }

    [Theory]
    [InlineData(11)]
    [InlineData(13)]
    public void MultiplicationIsAssociative(int degree)
    {
        var field = GetField(degree);
        var random = new Random(42);

        for (int i = 0; i < 1000; i++)
        {
            int a = random.Next(field.Order);
            int b = random.Next(field.Order);
            int c = random.Next(field.Order);

            int left = field.Multiply(
                field.Multiply(a, b), c);

            int right = field.Multiply(
                a, field.Multiply(b, c));

            Assert.Equal(left, right);
        }
    }

    [Theory]
    [InlineData(11)]
    [InlineData(13)]
    public void MultiplicationIsDistributive(int degree)
    {
        var field = GetField(degree);
        var random = new Random(42);

        for (int i = 0; i < 1000; i++)
        {
            int a = random.Next(field.Order);
            int b = random.Next(field.Order);
            int c = random.Next(field.Order);

            int left = field.Multiply(
                a, field.Add(b, c));

            int right = field.Add(
                field.Multiply(a, b),
                field.Multiply(a, c));

            Assert.Equal(left, right);
        }
    }

    [Theory]
    [InlineData(11, 0x537, 0x5D7)]
    [InlineData(13, 0x1234, 0x1955)]
    public void CubingProducesExpectedResult(
        int degree,
        int value,
        int expected)
    {
        var field = GetField(degree);

        Assert.Equal(expected, field.Cube(value));
    }

    [Theory]
    [InlineData(11)]
    [InlineData(13)]
    public void CubingIsPermutation(int degree)
    {
        var field = GetField(degree);

        var results = new HashSet<int>();

        for (int a = 0; a < field.Order; a++)
        {
            int result = field.Cube(a);

            Assert.InRange(result, 0, field.Order - 1);

            Assert.True(results.Add(result));
        }

        Assert.Equal(field.Order, results.Count);
    }

    [Theory]
    [InlineData(11)]
    [InlineData(13)]
    public void InvalidElementsThrowException(int degree)
    {
        var field = GetField(degree);

        Assert.Throws<ArgumentOutOfRangeException>(
            () => field.Add(-1, 0));

        Assert.Throws<ArgumentOutOfRangeException>(
            () => field.Multiply(field.Order, 1));

        Assert.Throws<ArgumentOutOfRangeException>(
            () => field.Multiply(1, field.Order));

        Assert.Throws<ArgumentOutOfRangeException>(
            () => field.Cube(-1));
    }
}