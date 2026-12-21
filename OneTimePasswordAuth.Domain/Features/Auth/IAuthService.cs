using OneTimePasswordAuth.Shared;

namespace OneTimePasswordAuth.Domain.Features.Auth;

public interface IAuthService
{
    Task<Result<LoginResponseModel>> LoginAsync(LoginRequestModel request, CancellationToken cancellationToken = default);
    Task<Result<LoginResponseModel>> ChangePasswordAsync(Guid userId, ChangePasswordRequestModel request, CancellationToken cancellationToken = default);
    Task<Result<RefreshTokenResponseModel>> RefreshAsync(RefreshTokenRequestModel request, CancellationToken cancellationToken = default);
    Task<Result> LogoutAsync(Guid userId, LogoutRequestModel request, CancellationToken cancellationToken = default);
    Task<Result<CurrentUserResponseModel>> GetCurrentUserAsync(Guid userId, CancellationToken cancellationToken = default);
}
