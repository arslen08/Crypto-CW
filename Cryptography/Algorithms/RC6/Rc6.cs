using System.Numerics;
using System.Buffers.Binary;
using Cryptography.Interfaces;

namespace Cryptography.Algorithms.RC6;

public sealed class Rc6 : ISymmetricCipher
{
    private const int Rounds = Rc6KeyExpansion.Rounds;

    private uint[]? _roundKeys;

    public int BlockSize => 16;

    public void SetKey(ReadOnlySpan<byte> key)
    {
        uint[] expandedKey = Rc6KeyExpansion.Expand(key);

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

        uint[] s = GetRoundKeys();

        uint a = BinaryPrimitives.ReadUInt32LittleEndian(
            input.Slice(0, 4));

        uint b = BinaryPrimitives.ReadUInt32LittleEndian(
            input.Slice(4, 4));

        uint c = BinaryPrimitives.ReadUInt32LittleEndian(
            input.Slice(8, 4));

        uint d = BinaryPrimitives.ReadUInt32LittleEndian(
            input.Slice(12, 4));

        unchecked
        {
            b += s[0];
            d += s[1];

            for (int i = 1; i <= Rounds; i++)
            {
                uint t = BitOperations.RotateLeft(
                    b * (2u * b + 1u), 5);

                uint u = BitOperations.RotateLeft(
                    d * (2u * d + 1u), 5);

                a = BitOperations.RotateLeft(
                    a ^ t, (int)(u & 31u)) + s[2 * i];

                c = BitOperations.RotateLeft(
                    c ^ u, (int)(t & 31u)) + s[2 * i + 1];

                (a, b, c, d) = (b, c, d, a);
            }

            a += s[2 * Rounds + 2];
            c += s[2 * Rounds + 3];
        }

        BinaryPrimitives.WriteUInt32LittleEndian(
            output.Slice(0, 4), a);

        BinaryPrimitives.WriteUInt32LittleEndian(
            output.Slice(4, 4), b);

        BinaryPrimitives.WriteUInt32LittleEndian(
            output.Slice(8, 4), c);

        BinaryPrimitives.WriteUInt32LittleEndian(
            output.Slice(12, 4), d);
    }

    public void DecryptBlock(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        ValidateBuffers(input, output);

        uint[] s = GetRoundKeys();

        uint a = BinaryPrimitives.ReadUInt32LittleEndian(
            input.Slice(0, 4));

        uint b = BinaryPrimitives.ReadUInt32LittleEndian(
            input.Slice(4, 4));

        uint c = BinaryPrimitives.ReadUInt32LittleEndian(
            input.Slice(8, 4));

        uint d = BinaryPrimitives.ReadUInt32LittleEndian(
            input.Slice(12, 4));

        unchecked
        {
            c -= s[2 * Rounds + 3];
            a -= s[2 * Rounds + 2];

            for (int i = Rounds; i >= 1; i--)
            {
                (a, b, c, d) = (d, a, b, c);

                uint u = BitOperations.RotateLeft(
                    d * (2u * d + 1u), 5);

                uint t = BitOperations.RotateLeft(
                    b * (2u * b + 1u), 5);

                c = BitOperations.RotateRight(
                    c - s[2 * i + 1],
                    (int)(t & 31u)) ^ u;

                a = BitOperations.RotateRight(
                    a - s[2 * i],
                    (int)(u & 31u)) ^ t;
            }

            d -= s[1];
            b -= s[0];
        }

        BinaryPrimitives.WriteUInt32LittleEndian(
            output.Slice(0, 4), a);

        BinaryPrimitives.WriteUInt32LittleEndian(
            output.Slice(4, 4), b);

        BinaryPrimitives.WriteUInt32LittleEndian(
            output.Slice(8, 4), c);

        BinaryPrimitives.WriteUInt32LittleEndian(
            output.Slice(12, 4), d);
    }

    private uint[] GetRoundKeys()
    {
        return _roundKeys ?? throw new InvalidOperationException(
            "Перед использованием RC6 необходимо установить ключ.");
    }

    private void ValidateBuffers(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        if (input.Length != BlockSize)
        {
            throw new ArgumentException(
                $"Размер входного блока должен составлять {BlockSize} байт.",
                nameof(input));
        }

        if (output.Length < BlockSize)
        {
            throw new ArgumentException(
                $"Размер выходного буфера должен быть не менее {BlockSize} байт.",
                nameof(output));
        }
    }
}