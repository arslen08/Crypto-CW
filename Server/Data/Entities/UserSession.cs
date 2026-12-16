namespace Server.Data.Entities;

public class UserSession
{
    public Guid Id { get; set; }

    public Guid UserId { get; set; }

    public required byte[] TokenHash { get; set; }

    public DateTime ExpiresAt { get; set; }

    public User User { get; set; } = null!;
}