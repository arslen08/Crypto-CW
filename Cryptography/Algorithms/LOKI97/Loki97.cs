using System.Buffers.Binary;
using Cryptography.Interfaces;

namespace Cryptography.Algorithms.LOKI97;

public sealed class Loki97 : ISymmetricCipher
{
    private const int Rounds = Loki97KeyExpansion.Rounds;

    private ulong[]? _roundKeys;

    public int BlockSize => 16;

    public void SetKey(ReadOnlySpan<byte> key)
    {
        ulong[] expandedKey = Loki97KeyExpansion.Expand(key);

        if (_roundKeys is not null)
        {
            Array.Clear(_roundKeys, 0, _roundKeys.Length);
        }

        _roundKeys = expandedKey;
    }

    public void EncryptBlock(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        ValidateBuffers(input, output);

        ulong[] sk = GetRoundKeys();

        ulong left = BinaryPrimitives.ReadUInt64BigEndian(
            input.Slice(0, 8));

        ulong right = BinaryPrimitives.ReadUInt64BigEndian(
            input.Slice(8, 8));

        unchecked
        {
            for (int round = 0; round < Rounds; round++)
            {
                int index = round * 3;

                ulong t = right + sk[index];

                ulong newRight = left ^
                    Loki97RoundFunction.Transform(
                        t, sk[index + 1]);

                ulong newLeft = t + sk[index + 2];

                left = newLeft;
                right = newRight;
            }
        }

        BinaryPrimitives.WriteUInt64BigEndian(
            output.Slice(0, 8), right);

        BinaryPrimitives.WriteUInt64BigEndian(
            output.Slice(8, 8), left);
    }

    public void DecryptBlock(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        ValidateBuffers(input, output);

        ulong[] sk = GetRoundKeys();

        ulong right = BinaryPrimitives.ReadUInt64BigEndian(
            input.Slice(0, 8));

        ulong left = BinaryPrimitives.ReadUInt64BigEndian(
            input.Slice(8, 8));

        unchecked
        {
            for (int round = Rounds - 1; round >= 0; round--)
            {
                int index = round * 3;

                ulong t = left - sk[index + 2];

                ulong previousLeft = right ^
                    Loki97RoundFunction.Transform(
                        t, sk[index + 1]);

                ulong previousRight = t - sk[index];

                left = previousLeft;
                right = previousRight;
            }
        }

        BinaryPrimitives.WriteUInt64BigEndian(
            output.Slice(0, 8), left);

        BinaryPrimitives.WriteUInt64BigEndian(
            output.Slice(8, 8), right);
    }

    private ulong[] GetRoundKeys()
    {
        return _roundKeys ??
            throw new InvalidOperationException(
                "Перед использованием LOKI97 " +
                "необходимо установить ключ.");
    }

    private void ValidateBuffers(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        if (input.Length != BlockSize)
        {
            throw new ArgumentException(
                $"Размер входного блока должен составлять " +
                $"{BlockSize} байт.",
                nameof(input));
        }

        if (output.Length < BlockSize)
        {
            throw new ArgumentException(
                $"Размер выходного буфера должен быть " +
                $"не менее {BlockSize} байт.",
                nameof(output));
        }
    }
}