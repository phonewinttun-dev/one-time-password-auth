using System;
using System.Collections.Generic;

namespace OneTimePasswordAuth.Database.AppDbContextModels;

public partial class TblUser
{
    public Guid Id { get; set; }

    public string Name { get; set; } = null!;

    public string MobileNumber { get; set; } = null!;

    public string PasswordHash { get; set; } = null!;

    public DateTimeOffset? TemporaryPasswordExpiresAt { get; set; }
}
