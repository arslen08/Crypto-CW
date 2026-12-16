namespace Server.Authentication;

public sealed record PasswordHashResult(
    byte[] Hash,
    byte[] Salt,
    int Iterations);