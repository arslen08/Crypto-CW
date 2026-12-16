namespace Cryptography.Common;

public enum CipherMode : byte
{
    ECB = 1,
    CBC = 2,
    CFB = 3,
    OFB = 4,
    CTR = 5
}