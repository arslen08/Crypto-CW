using Cryptography.Interfaces;
using Cryptography.Algorithms.RC6;
using Cryptography.Algorithms.LOKI97;

namespace Cryptography.Common;

public static class CipherFactory
{
    public static ISymmetricCipher Create(
        CipherAlgorithm algorithm)
    {
        return algorithm switch
        {
            CipherAlgorithm.RC6 => new Rc6(),

            CipherAlgorithm.LOKI97 => new Loki97(),

            _ => throw new ArgumentOutOfRangeException(
                nameof(algorithm),
                "Неизвестный алгоритм шифрования.")
        };
    }
}