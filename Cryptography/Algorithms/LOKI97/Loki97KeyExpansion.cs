using System.Buffers.Binary;

namespace Cryptography.Algorithms.LOKI97;

internal static class Loki97KeyExpansion
{
    internal const int Rounds = 16;

    private const int RoundKeyCount = 3 * Rounds;

    private const ulong Delta = 0x9E3779B97F4A7C15UL;

    public static ulong[] Expand(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException(
                "LOKI97 поддерживает ключи размером " +
                "128, 192 и 256 бит.",
                nameof(key));
        }

        ulong ka = BinaryPrimitives.ReadUInt64BigEndian(
            key.Slice(0, 8));

        ulong kb = BinaryPrimitives.ReadUInt64BigEndian(
            key.Slice(8, 8));

        ulong k4 = ka;
        ulong k3 = kb;
        ulong k2;
        ulong k1;

        switch (key.Length)
        {
            case 16:
                k2 = Loki97RoundFunction.Transform(kb, ka);
                k1 = Loki97RoundFunction.Transform(ka, kb);
                break;

            case 24:
                k2 = BinaryPrimitives.ReadUInt64BigEndian(
                    key.Slice(16, 8));

                k1 = Loki97RoundFunction.Transform(ka, kb);
                break;

            case 32:
                k2 = BinaryPrimitives.ReadUInt64BigEndian(
                    key.Slice(16, 8));

                k1 = BinaryPrimitives.ReadUInt64BigEndian(
                    key.Slice(24, 8));
                break;

            default:
                throw new ArgumentException(
                    "Некорректный размер ключа.",
                    nameof(key));
        }

        ulong[] roundKeys = new ulong[RoundKeyCount];

        unchecked
        {
            for (int i = 0; i < RoundKeyCount; i++)
            {
                ulong a = k1 + k3 + Delta * (ulong)(i + 1);

                ulong g = Loki97RoundFunction.Transform(a, k2);

                ulong subKey = k4 ^ g;

                roundKeys[i] = subKey;

                (k4, k3, k2, k1) = (k3, k2, k1, subKey);
            }
        }

        return roundKeys;
    }
}