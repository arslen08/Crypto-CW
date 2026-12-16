using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Server.Data.Entities;

namespace Server.Data.Configurations;

public class UserConfiguration : IEntityTypeConfiguration<User>
{
    public void Configure(EntityTypeBuilder<User> builder)
    {
        builder.ToTable("Users", table =>
        {
            table.HasCheckConstraint(
                "CK_Users_PasswordIterations",
                "\"PasswordIterations\" > 0");

            table.HasCheckConstraint(
                "CK_Users_Login_Length",
                "length(\"Login\") BETWEEN 1 AND 64");
        });

        builder.HasKey(user => user.Id);

        builder.Property(user => user.Login)
            .IsRequired()
            .HasMaxLength(64);

        builder.HasIndex(user => user.Login)
            .IsUnique();

        builder.Property(user => user.PasswordHash)
            .IsRequired();

        builder.Property(user => user.PasswordSalt)
            .IsRequired();

        builder.Property(user => user.PasswordIterations)
            .IsRequired();

        builder.Property(user => user.CreatedAt)
            .IsRequired();
    }
}