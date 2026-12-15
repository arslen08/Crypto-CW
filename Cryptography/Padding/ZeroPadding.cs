namespace Cryptography.Padding;

public sealed class ZeroPadding : BlockPadding
{
    public override bool AddsBlockWhenAligned => false;

    protected override void FillPadding(
        Span<byte> padding)
    {
        padding.Clear();
    }

    protected override bool IsValidPadding(
        ReadOnlySpan<byte> padding)
    {
        foreach (byte value in padding)
        {
            if (value != 0)
            {
                return false;
            }
        }

        return true;
    }
}