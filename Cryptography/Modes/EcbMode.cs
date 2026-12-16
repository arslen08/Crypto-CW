using Cryptography.Interfaces;

namespace Cryptography.Modes;

public sealed class EcbMode : CipherModeBase
{
    private readonly bool _encrypting;

    public override bool RequiresPadding => true;

    public EcbMode(
        ISymmetricCipher cipher,
        bool encrypting)
        : base(cipher)
    {
        _encrypting = encrypting;
    }

    protected override void TransformCore(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        if (_encrypting)
        {
            Cipher.EncryptBlock(input, output);
        }
        else
        {
            Cipher.DecryptBlock(input, output);
        }
    }
}