namespace Server.Data.Entities;

public class User
{
    public Guid Id { get; set; }

    public required string Login { get; set; }

    public required byte[] PasswordHash { get; set; }

    public required byte[] PasswordSalt { get; set; }

    public int PasswordIterations { get; set; }

    public DateTime CreatedAt { get; set; }

    public ICollection<UserFile> Files { get; set; } = new List<UserFile>();

    public ICollection<UserSession> Sessions { get; set; } = new List<UserSession>();
}