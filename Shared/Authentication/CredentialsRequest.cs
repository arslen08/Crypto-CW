namespace Shared.Authentication;

public sealed class CredentialsRequest
{
    public string? Login { get; init; }

    public string? Password { get; init; }
}