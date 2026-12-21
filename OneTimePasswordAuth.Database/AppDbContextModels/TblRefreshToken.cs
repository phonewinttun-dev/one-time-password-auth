using System;
using System.Collections.Generic;

namespace OneTimePasswordAuth.Database.AppDbContextModels;

public partial class TblRefreshToken
{
    public Guid Id { get; set; }

    public Guid UserId { get; set; }

    public byte[] TokenHash { get; set; } = null!;

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }
}
