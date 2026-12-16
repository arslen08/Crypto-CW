namespace Shared.Authentication;

public sealed class LoginResponse
{
    public required string Token { get; init; }

    public DateTime ExpiresAt { get; init; }
}