using Cryptography.Interfaces;

namespace Cryptography.Modes;

public sealed class OfbMode : CipherModeBase
{
    private readonly byte[] _feedback;

    public override bool RequiresPadding => false;

    public OfbMode(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> iv)
        : base(cipher)
    {
        _feedback = CopyIv(iv);
    }

    protected override void TransformCore(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        Span<byte> gamma =
            stackalloc byte[BlockSize];

        Cipher.EncryptBlock(_feedback, gamma);

        gamma.CopyTo(_feedback);

        Xor(input, gamma, output);
    }
}