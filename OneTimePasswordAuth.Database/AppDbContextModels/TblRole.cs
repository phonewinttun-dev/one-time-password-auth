using System;
using System.Collections.Generic;

namespace OneTimePasswordAuth.Database.AppDbContextModels;

public partial class TblRole
{
    public Guid Id { get; set; }

    public string Name { get; set; } = null!;
}
