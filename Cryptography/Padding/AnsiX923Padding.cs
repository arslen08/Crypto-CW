namespace Cryptography.Padding;

public sealed class AnsiX923Padding : BlockPadding
{
    protected override void FillPadding(
        Span<byte> padding)
    {
        padding.Clear();

        padding[^1] = (byte)padding.Length;
    }

    protected override bool IsValidPadding(
        ReadOnlySpan<byte> padding)
    {
        if (padding[^1] != padding.Length)
        {
            return false;
        }

        foreach (byte value in padding[..^1])
        {
            if (value != 0)
            {
                return false;
            }
        }

        return true;
    }
}