using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Padding;

public abstract class BlockPadding : IPadding
{
    public virtual bool AddsBlockWhenAligned => true;

    public int Pad(
        ReadOnlySpan<byte> tail,
        Span<byte> output)
    {
        ValidateBlockSize(output.Length);

        if (tail.Length >= output.Length)
        {
            throw new ArgumentException(
                "Размер остатка должен быть меньше размера блока.",
                nameof(tail));
        }

        if (tail.IsEmpty && !AddsBlockWhenAligned)
        {
            return 0;
        }

        tail.CopyTo(output);

        Span<byte> padding = output[tail.Length..];

        FillPadding(padding);

        return output.Length;
    }

    public int Unpad(
        ReadOnlySpan<byte> block,
        int expectedDataLength)
    {
        ValidateBlockSize(block.Length);

        if (expectedDataLength < 0 ||
            expectedDataLength >= block.Length)
        {
            throw new CryptographicException(
                "Некорректная длина исходных данных.");
        }

        ReadOnlySpan<byte> padding =
            block[expectedDataLength..];

        if (!IsValidPadding(padding))
        {
            throw new CryptographicException(
                "Некорректная набивка.");
        }

        return expectedDataLength;
    }

    protected abstract void FillPadding(
        Span<byte> padding);

    protected abstract bool IsValidPadding(
        ReadOnlySpan<byte> padding);

    private static void ValidateBlockSize(int blockSize)
    {
        if (blockSize is < 1 or > 255)
        {
            throw new ArgumentOutOfRangeException(
                nameof(blockSize),
                "Размер блока должен быть от 1 до 255 байт.");
        }
    }
}