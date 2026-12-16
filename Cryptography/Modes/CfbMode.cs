using Cryptography.Interfaces;

namespace Cryptography.Modes;

public sealed class CfbMode : CipherModeBase
{
    private readonly bool _encrypting;

    private readonly byte[] _feedback;

    public override bool RequiresPadding => false;

    public CfbMode(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> iv,
        bool encrypting)
        : base(cipher)
    {
        _feedback = CopyIv(iv);
        _encrypting = encrypting;
    }

    protected override void TransformCore(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        Span<byte> gamma =
            stackalloc byte[BlockSize];

        Cipher.EncryptBlock(_feedback, gamma);

        Xor(input, gamma, output);

        if (input.Length == BlockSize)
        {
            if (_encrypting)
            {
                output.CopyTo(_feedback);
            }
            else
            {
                input.CopyTo(_feedback);
            }
        }
    }
}