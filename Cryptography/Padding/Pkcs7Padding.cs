namespace Cryptography.Padding;

public sealed class Pkcs7Padding : BlockPadding
{
    protected override void FillPadding(
        Span<byte> padding)
    {
        byte count = (byte)padding.Length;

        padding.Fill(count);
    }

    protected override bool IsValidPadding(
        ReadOnlySpan<byte> padding)
    {
        byte count = (byte)padding.Length;

        foreach (byte value in padding)
        {
            if (value != count)
            {
                return false;
            }
        }

        return true;
    }
}