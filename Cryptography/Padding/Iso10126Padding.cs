using System.Security.Cryptography;

namespace Cryptography.Padding;

public sealed class Iso10126Padding : BlockPadding
{
    protected override void FillPadding(
        Span<byte> padding)
    {
        RandomNumberGenerator.Fill(
            padding[..^1]);

        padding[^1] = (byte)padding.Length;
    }

    protected override bool IsValidPadding(
        ReadOnlySpan<byte> padding)
    {
        return padding[^1] == padding.Length;
    }
}