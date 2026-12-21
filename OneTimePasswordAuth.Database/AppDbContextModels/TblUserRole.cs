using System;
using System.Collections.Generic;

namespace OneTimePasswordAuth.Database.AppDbContextModels;

public partial class TblUserRole
{
    public Guid UserId { get; set; }

    public Guid RoleId { get; set; }
}
