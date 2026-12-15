namespace Cryptography.Interfaces;

public interface IPadding
{
    bool AddsBlockWhenAligned { get; }

    int Pad(
        ReadOnlySpan<byte> tail,
        Span<byte> output);

    int Unpad(
        ReadOnlySpan<byte> block,
        int expectedDataLength);
}