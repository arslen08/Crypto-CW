namespace Server.Authentication;

public interface IAuthService
{
    Task<RegistrationResult> RegisterAsync(
        string? login,
        string? password,
        CancellationToken cancellationToken = default);

    Task<LoginResult?> LoginAsync(
        string? login,
        string? password,
        CancellationToken cancellationToken = default);

    Task<bool> LogoutAsync(
        string? token,
        CancellationToken cancellationToken = default);
}