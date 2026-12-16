using System.Security.Cryptography;
using System.Text;
using Server.Authentication;

namespace Tests.Authentication;

public class SessionTokenServiceTests
{
    private readonly ISessionTokenService _service =
        new SessionTokenService();

    [Fact]
    public void Generate_ShouldReturnCorrectSizes()
    {
        var result = _service.Generate();

        Assert.Equal(64, result.Token.Length);
        Assert.Equal(32, result.TokenHash.Length);
    }

    [Fact]
    public void Generate_ShouldReturnHexToken()
    {
        var result = _service.Generate();

        Assert.Matches("^[0-9A-F]{64}$", result.Token);
    }

    [Fact]
    public void Generate_ShouldReturnCorrectHash()
    {
        var result = _service.Generate();

        byte[] expected = SHA256.HashData(
            Encoding.ASCII.GetBytes(result.Token));

        Assert.Equal(expected, result.TokenHash);
    }

    [Fact]
    public void Generate_ShouldProduceDifferentTokens()
    {
        var first = _service.Generate();
        var second = _service.Generate();

        Assert.NotEqual(first.Token, second.Token);

        Assert.False(
            first.TokenHash.SequenceEqual(second.TokenHash));
    }

    [Fact]
    public void TryHash_ValidToken_ShouldReturnCorrectHash()
    {
        var result = _service.Generate();

        bool success = _service.TryHash(
            result.Token, out byte[] hash);

        Assert.True(success);
        Assert.Equal(result.TokenHash, hash);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("123")]
    public void TryHash_InvalidLength_ShouldReturnFalse(string? token)
    {
        bool success = _service.TryHash(token, out byte[] hash);

        Assert.False(success);
        Assert.Empty(hash);
    }

    [Theory]
    [InlineData('G')]
    [InlineData('a')]
    [InlineData(' ')]
    public void TryHash_InvalidFormat_ShouldReturnFalse(char character)
    {
        string token = new string(character, 64);

        bool success = _service.TryHash(token, out byte[] hash);

        Assert.False(success);
        Assert.Empty(hash);
    }
}