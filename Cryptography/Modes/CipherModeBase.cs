using Cryptography.Interfaces;

namespace Cryptography.Modes;

public abstract class CipherModeBase : ICipherMode
{
    protected ISymmetricCipher Cipher { get; }

    public int BlockSize { get; }

    public abstract bool RequiresPadding { get; }

    private bool _finished;

    protected CipherModeBase(ISymmetricCipher cipher)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        if (cipher.BlockSize is < 1 or > 255)
        {
            throw new ArgumentException(
                "Некорректный размер блока.",
                nameof(cipher));
        }

        Cipher = cipher;
        BlockSize = cipher.BlockSize;
    }

    public void TransformBlock(
        ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        if (_finished)
        {
            throw new InvalidOperationException(
                "Последний неполный блок уже обработан.");
        }

        if (input.IsEmpty || input.Length > BlockSize)
        {
            throw new ArgumentException(
                "Некорректный размер входных данных.",
                nameof(input));
        }

        if (RequiresPadding && input.Length != BlockSize)
        {
            throw new ArgumentException(
                "Режим требует полного блока.",
                nameof(input));
        }

        if (output.Length < input.Length)
        {
            throw new ArgumentException(
                "Недостаточный размер выходного буфера.",
                nameof(output));
        }

        Span<byte> stableInput =
            stackalloc byte[input.Length];

        input.CopyTo(stableInput);

        TransformCore(
            stableInput,
            output[..input.Length]);

        if (input.Length < BlockSize)
        {
            _finished = true;
        }
    }

    protected abstract void TransformCore(
        ReadOnlySpan<byte> input,
        Span<byte> output);

    protected byte[] CopyIv(ReadOnlySpan<byte> iv)
    {
        if (iv.Length != BlockSize)
        {
            throw new ArgumentException(
                $"Размер IV должен составлять {BlockSize} байт.",
                nameof(iv));
        }

        return iv.ToArray();
    }

    protected static void Xor(
        ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> gamma,
        Span<byte> output)
    {
        for (int i = 0; i < input.Length; i++)
        {
            output[i] = (byte)(input[i] ^ gamma[i]);
        }
    }
}