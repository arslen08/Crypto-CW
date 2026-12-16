using Server.Authentication;
using Xunit;

namespace Tests.Authentication;

public class PasswordHasherTests
{
    private readonly IPasswordHasher _hasher =
        new Pbkdf2PasswordHasher();

    [Fact]
    public void Hash_ShouldReturnCorrectSizes()
    {
        var result = _hasher.Hash("TestPassword123");

        Assert.Equal(32, result.Hash.Length);
        Assert.Equal(16, result.Salt.Length);
        Assert.Equal(600_000, result.Iterations);
    }

    [Fact]
    public void Verify_CorrectPassword_ShouldReturnTrue()
    {
        const string password = "TestPassword123";

        var result = _hasher.Hash(password);

        Assert.True(_hasher.Verify(
            password,
            result.Hash,
            result.Salt,
            result.Iterations));
    }

    [Fact]
    public void Verify_IncorrectPassword_ShouldReturnFalse()
    {
        var result = _hasher.Hash("TestPassword123");

        Assert.False(_hasher.Verify(
            "IncorrectPassword",
            result.Hash,
            result.Salt,
            result.Iterations));
    }

    [Fact]
    public void Hash_SamePassword_ShouldProduceDifferentResults()
    {
        var first = _hasher.Hash("TestPassword123");
        var second = _hasher.Hash("TestPassword123");

        Assert.False(first.Salt.SequenceEqual(second.Salt));
        Assert.False(first.Hash.SequenceEqual(second.Hash));
    }

    [Fact]
    public void Hash_EmptyPassword_ShouldThrow()
    {
        Assert.Throws<ArgumentException>(
            () => _hasher.Hash(string.Empty));
    }

    [Fact]
    public void Verify_ModifiedHash_ShouldReturnFalse()
    {
        const string password = "TestPassword123";

        var result = _hasher.Hash(password);

        result.Hash[0] ^= 0xFF;

        Assert.False(_hasher.Verify(
            password,
            result.Hash,
            result.Salt,
            result.Iterations));
    }

    [Fact]
    public void Verify_InvalidIterations_ShouldReturnFalse()
    {
        Assert.False(_hasher.Verify(
            "TestPassword123",
            new byte[32],
            new byte[16],
            0));
    }
}