namespace Cryptography.Mathematics;

public sealed class GaloisField
{
    public static GaloisField Gf11 { get; } =
        new GaloisField(11, 0xAA7);

    public static GaloisField Gf13 { get; } =
        new GaloisField(13, 0x2911);

    public int Degree { get; }

    public int Modulus { get; }

    public int Order { get; }

    private GaloisField(int degree, int modulus)
    {
        Degree = degree;
        Modulus = modulus;
        Order = 1 << degree;
    }

    public int Add(int a, int b)
    {
        ValidateElement(a);
        ValidateElement(b);

        return a ^ b;
    }

    public int Multiply(int a, int b)
    {
        ValidateElement(a);
        ValidateElement(b);

        int result = 0;

        while (b != 0)
        {
            if ((b & 1) != 0)
            {
                result ^= a;
            }

            b >>= 1;

            a <<= 1;

            if ((a & Order) != 0)
            {
                a ^= Modulus;
            }
        }

        return result;
    }

    public int Cube(int value)
    {
        return Multiply(
            Multiply(value, value),
            value);
    }

    private void ValidateElement(int value)
    {
        if (value < 0 || value >= Order)
        {
            throw new ArgumentOutOfRangeException(
                nameof(value),
                $"Элемент поля GF(2^{Degree}) " +
                $"должен принадлежать диапазону " +
                $"[0, {Order - 1}].");
        }
    }
}