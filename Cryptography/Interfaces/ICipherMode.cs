namespace Cryptography.Interfaces;

public interface ICipherMode
{
    int BlockSize { get; }

    bool RequiresPadding { get; }

    void TransformBlock(
        ReadOnlySpan<byte> input,
        Span<byte> output);
}