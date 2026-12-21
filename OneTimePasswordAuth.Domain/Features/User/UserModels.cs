namespace OneTimePasswordAuth.Domain.Features.User;

public sealed record CreateUserRequestModel(
    string Name,
    string MobileNumber,
    string RoleName);

public sealed record CreateUserResponseModel(
    Guid UserId,
    string Name,
    string MobileNumber,
    Guid RoleId,
    string RoleName,
    string TemporaryPassword,
    DateTimeOffset TemporaryPasswordExpiresAt);

public sealed record BatchCreateUsersRequestModel(
    IReadOnlyList<CreateUserRequestModel> Users);

public sealed record BatchCreateUserItemResult(
    string MobileNumber,
    bool IsSuccess,
    string Message,
    CreateUserResponseModel? User);

public sealed record BatchCreateUsersResponseModel(
    int TotalCount,
    int SucceededCount,
    int FailedCount,
    IReadOnlyList<BatchCreateUserItemResult> Results);
