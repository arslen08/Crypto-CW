using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Server.Data.Entities;

namespace Server.Data.Configurations;

public class UserFileConfiguration : IEntityTypeConfiguration<UserFile>
{
    public void Configure(EntityTypeBuilder<UserFile> builder)
    {
        builder.ToTable("UserFiles", table =>
        {
            table.HasCheckConstraint(
                "CK_UserFiles_Size",
                "\"Size\" >= 0");

            table.HasCheckConstraint(
                "CK_UserFiles_FileName_Length",
                "length(\"FileName\") BETWEEN 1 AND 255");
        });

        builder.HasKey(file => file.Id);

        builder.Property(file => file.FileName)
            .IsRequired()
            .HasMaxLength(255);

        builder.Property(file => file.VirtualPath)
            .IsRequired();

        builder.Property(file => file.Size)
            .IsRequired();

        builder.Property(file => file.UploadedAt)
            .IsRequired();

        builder.HasOne(file => file.User)
            .WithMany(user => user.Files)
            .HasForeignKey(file => file.UserId)
            .OnDelete(DeleteBehavior.Restrict);

        builder.HasIndex(file => file.UserId);
    }
}