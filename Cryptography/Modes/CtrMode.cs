using System.Security.Cryptography;
using Cryptography.Interfaces;

namespace Cryptography.Modes;

public sealed class CtrMode : CipherModeBase
{
    private readonly byte[] _counter;

    private bool _counterExhausted;

    public override bool RequiresPadding => false;

    public CtrMode(
        ISymmetricCipher cipher,
        ReadOnlySpan<byte> initialCounter)
        : base(cipher)
    {
        _counter = CopyIv(initialCounter);
    }

    protected override void TransformCore(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        if (_counterExhausted)
        {
            throw new CryptographicException(
                "Достигнуто максимальное значение счётчика.");
        }

        Span<byte> gamma =
            stackalloc byte[BlockSize];

        Cipher.EncryptBlock(_counter, gamma);

        Xor(input, gamma, output);

        IncrementCounter();
    }

    private void IncrementCounter()
    {
        for (int i = _counter.Length - 1; i >= 0; i--)
        {
            if (_counter[i] == byte.MaxValue)
            {
                _counter[i] = 0;
            }
            else
            {
                _counter[i]++;
                return;
            }
        }

        _counterExhausted = true;
    }
}