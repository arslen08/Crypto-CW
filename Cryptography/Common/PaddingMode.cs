namespace Cryptography.Common;

public enum PaddingMode : byte
{
    None = 0,
    Zero = 1,
    PKCS7 = 2,
    ANSI_X923 = 3,
    ISO10126 = 4
}