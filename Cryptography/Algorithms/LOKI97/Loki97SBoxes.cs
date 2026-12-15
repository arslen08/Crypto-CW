using Cryptography.Mathematics;

namespace Cryptography.Algorithms.LOKI97;

public static class Loki97SBoxes
{
    public const int S1Size = 1 << 13;
    public const int S2Size = 1 << 11;

    private const int S1Mask = S1Size - 1;
    private const int S2Mask = S2Size - 1;

    private static readonly byte[] S1Table =
        GenerateTable(GaloisField.Gf13, S1Mask);

    private static readonly byte[] S2Table =
        GenerateTable(GaloisField.Gf11, S2Mask);

    public static byte S1(int value)
    {
        if (value < 0 || value >= S1Size)
        {
            throw new ArgumentOutOfRangeException(
                nameof(value));
        }

        return S1Table[value];
    }

    public static byte S2(int value)
    {
        if (value < 0 || value >= S2Size)
        {
            throw new ArgumentOutOfRangeException(
                nameof(value));
        }

        return S2Table[value];
    }

    private static byte[] GenerateTable(
        GaloisField field,
        int mask)
    {
        byte[] table = new byte[field.Order];

        for (int x = 0; x < field.Order; x++)
        {
            int inverted = x ^ mask;

            int cubed = field.Cube(inverted);

            table[x] = (byte)(cubed & 0xFF);
        }

        return table;
    }
}