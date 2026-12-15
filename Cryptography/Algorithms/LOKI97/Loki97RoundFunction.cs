using System.Numerics;

namespace Cryptography.Algorithms.LOKI97;

public static class Loki97RoundFunction
{
    private const int S1Mask = 0x1FFF;
    private const int S2Mask = 0x7FF;

    public static ulong Transform(ulong a, ulong b)
    {
        ulong kp = KeyedPermutation(a, b);

        ulong sa = ExpansionAndSubstitution(kp);

        ulong p = Permutation(sa);

        return SecondSubstitution(p, b);
    }

    private static ulong KeyedPermutation(ulong a, ulong b)
    {
        uint left = (uint)(a >> 32);

        uint right = (uint)(a & 0xFFFFFFFFUL);

        uint key = (uint)(b & 0xFFFFFFFFUL);

        uint exchange = (left ^ right) & key;

        left ^= exchange;
        right ^= exchange;

        return ((ulong)left << 32) | right;
    }

    private static ulong ExpansionAndSubstitution(ulong value)
    {
        ulong result = 0;

        for (int i = 0; i < 8; i++)
        {
            ulong rotated = BitOperations.RotateRight(
                value, i * 8);

            bool useS1 = i is 0 or 2 or 5 or 7;

            byte substituted;

            if (useS1)
            {
                int index = (int)(rotated & S1Mask);

                substituted = Loki97SBoxes.S1(index);
            }
            else
            {
                int index = (int)(rotated & S2Mask);

                substituted = Loki97SBoxes.S2(index);
            }

            result |= (ulong)substituted << (i * 8);
        }

        return result;
    }

    private static ulong Permutation(ulong value)
    {
        ulong result = 0;

        for (int i = 0; i < 64; i++)
        {
            ulong bit = (value >> i) & 1UL;

            int destination =
                8 * (i % 8) + 7 - i / 8;

            result |= bit << destination;
        }

        return result;
    }

    private static ulong SecondSubstitution(
        ulong value,
        ulong b)
    {
        ulong result = 0;

        uint key = (uint)(b >> 32);

        for (int i = 0; i < 8; i++)
        {
            int data = (int)(
                (value >> (i * 8)) & 0xFFUL);

            bool useS1 = i is 0 or 1 or 4 or 5;

            byte substituted;

            if (useS1)
            {
                int keyBits = (int)(key & 0x1Fu);

                int index = data | (keyBits << 8);

                substituted = Loki97SBoxes.S1(index);

                key >>= 5;
            }
            else
            {
                int keyBits = (int)(key & 0x07u);

                int index = data | (keyBits << 8);

                substituted = Loki97SBoxes.S2(index);

                key >>= 3;
            }

            result |= (ulong)substituted << (i * 8);
        }

        return result;
    }
}