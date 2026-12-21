using OneTimePasswordAuth.Shared;

namespace OneTimePasswordAuth.Domain.Features.User;

public interface IUserService
{
    Task<Result<CreateUserResponseModel>> CreateAsync(CreateUserRequestModel request, CancellationToken cancellationToken = default);
    Task<Result<BatchCreateUsersResponseModel>> BatchCreateAsync(BatchCreateUsersRequestModel request, CancellationToken cancellationToken = default);
}
