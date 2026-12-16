namespace Server.Data.Entities;

public class UserFile
{
    public Guid Id { get; set; }

    public Guid UserId { get; set; }

    public required string FileName { get; set; }

    public required string VirtualPath { get; set; }

    public long Size { get; set; }

    public DateTime UploadedAt { get; set; }

    public User User { get; set; } = null!;
}