using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore;

namespace OneTimePasswordAuth.Database.AppDbContextModels;

public partial class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options)
        : base(options)
    {
    }

    public virtual DbSet<TblRefreshToken> TblRefreshTokens { get; set; }

    public virtual DbSet<TblRole> TblRoles { get; set; }

    public virtual DbSet<TblUser> TblUsers { get; set; }

    public virtual DbSet<TblUserRole> TblUserRoles { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<TblRefreshToken>(entity =>
        {
            entity.HasKey(e => e.Id).HasName("PK__TblRefre__3214EC07B86C0E2B");

            entity.ToTable("TblRefreshToken");

            entity.HasIndex(e => e.TokenHash, "UQ__TblRefre__BCB33F92178CF0C5").IsUnique();

            entity.Property(e => e.Id).HasDefaultValueSql("(newid())");
            entity.Property(e => e.TokenHash)
                .HasMaxLength(32)
                .IsFixedLength();
        });

        modelBuilder.Entity<TblRole>(entity =>
        {
            entity.HasKey(e => e.Id).HasName("PK__TblRole__3214EC07466108E2");

            entity.ToTable("TblRole");

            entity.HasIndex(e => e.Name, "UQ__TblRole__737584F68DD5C3A5").IsUnique();

            entity.Property(e => e.Id).HasDefaultValueSql("(newid())");
            entity.Property(e => e.Name).HasMaxLength(50);
        });

        modelBuilder.Entity<TblUser>(entity =>
        {
            entity.HasKey(e => e.Id).HasName("PK__TblUser__3214EC0717AE7DEE");

            entity.ToTable("TblUser");

            entity.HasIndex(e => e.MobileNumber, "UQ__TblUser__250375B1285F3CBA").IsUnique();

            entity.Property(e => e.Id).HasDefaultValueSql("(newid())");
            entity.Property(e => e.MobileNumber).HasMaxLength(20);
            entity.Property(e => e.Name).HasMaxLength(50);
            entity.Property(e => e.PasswordHash).HasMaxLength(225);
        });

        modelBuilder.Entity<TblUserRole>(entity =>
        {
            entity.HasKey(e => new { e.UserId, e.RoleId }).HasName("PK__TblUserR__AF2760ADE09D097D");

            entity.ToTable("TblUserRole");
        });

        OnModelCreatingPartial(modelBuilder);
    }

    partial void OnModelCreatingPartial(ModelBuilder modelBuilder);
}
