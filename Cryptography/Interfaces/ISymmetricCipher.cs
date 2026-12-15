namespace Cryptography.Interfaces;

public interface ISymmetricCipher
{
    int BlockSize { get; }

    void SetKey(ReadOnlySpan<byte> key);

    void EncryptBlock(
        ReadOnlySpan<byte> input,
        Span<byte> output);

    void DecryptBlock(
        ReadOnlySpan<byte> input,
        Span<byte> output);
}