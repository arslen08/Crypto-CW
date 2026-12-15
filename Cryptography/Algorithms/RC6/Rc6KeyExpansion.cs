using System.Numerics;
using System.Buffers.Binary;

namespace Cryptography.Algorithms.RC6;

internal static class Rc6KeyExpansion
{
    internal const int Rounds = 20;

    private const uint P32 = 0xB7E15163;
    private const uint Q32 = 0x9E3779B9;

    private const int RoundKeyCount = 2 * Rounds + 4;

    public static uint[] Expand(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException(
                "RC6 поддерживает ключи размером 128, 192 и 256 бит.",
                nameof(key));
        }

        int c = key.Length / sizeof(uint);

        uint[] l = new uint[c];
        uint[] s = new uint[RoundKeyCount];

        for (int i = 0; i < c; i++)
        {
            l[i] = BinaryPrimitives.ReadUInt32LittleEndian(
                key.Slice(i * sizeof(uint), sizeof(uint)));
        }

        unchecked
        {
            s[0] = P32;

            for (int i = 1; i < RoundKeyCount; i++)
            {
                s[i] = s[i - 1] + Q32;
            }

            uint a = 0;
            uint b = 0;

            int iIndex = 0;
            int jIndex = 0;

            int iterations = 3 * Math.Max(c, RoundKeyCount);

            for (int k = 0; k < iterations; k++)
            {
                a = s[iIndex] = BitOperations.RotateLeft(
                    s[iIndex] + a + b, 3);

                b = l[jIndex] = BitOperations.RotateLeft(
                    l[jIndex] + a + b,
                    (int)((a + b) & 31u));

                iIndex = (iIndex + 1) % RoundKeyCount;
                jIndex = (jIndex + 1) % c;
            }
        }

        Array.Clear(l, 0, l.Length);

        return s;
    }
}