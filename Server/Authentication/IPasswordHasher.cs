namespace Server.Authentication;

public interface IPasswordHasher
{
    PasswordHashResult Hash(string password);

    bool Verify(
        string password,
        byte[] hash,
        byte[] salt,
        int iterations);
}