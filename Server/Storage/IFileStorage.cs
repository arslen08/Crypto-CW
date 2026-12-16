namespace Server.Storage;

public interface IFileStorage
{
    Task<long> SaveAsync(
        Guid userId,
        Guid fileId,
        Stream source,
        CancellationToken cancellationToken = default);

    Stream OpenRead(Guid userId, Guid fileId);

    void Delete(Guid userId, Guid fileId);
}