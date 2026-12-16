using Cryptography.Interfaces;

namespace Cryptography.Modes;

public sealed class CbcMode : CipherModeBase
{
    private readonly bool _encrypting;

    private readonly byte[] _previousBlock;

    public override bool RequiresPadding => true;

    public CbcMode(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> iv,
        bool encrypting)
        : base(cipher)
    {
        _previousBlock = CopyIv(iv);
        _encrypting = encrypting;
    }

    protected override void TransformCore(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        if (_encrypting)
        {
            Encrypt(input, output);
        }
        else
        {
            Decrypt(input, output);
        }
    }

    private void Encrypt(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        Span<byte> buffer =
            stackalloc byte[BlockSize];

        Xor(input, _previousBlock, buffer);

        Cipher.EncryptBlock(buffer, output);

        output.CopyTo(_previousBlock);
    }

    private void Decrypt(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        Cipher.DecryptBlock(input, output);

        Xor(output, _previousBlock, output);

        input.CopyTo(_previousBlock);
    }
}