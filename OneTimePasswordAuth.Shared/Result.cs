using System.Text.Json.Serialization;

namespace OneTimePasswordAuth.Shared;

public enum ErrorType
{
    None = 0,
    Validation = 1,
    Unauthorized = 2,
    Forbidden = 3,
    NotFound = 4,
    Conflict = 5,
    SystemError = 6
}

public class Result
{
    public bool IsSuccess { get; init; }
    public string Message { get; init; }
    public ErrorType ErrorType { get; init; }
    public bool IsFailure => !IsSuccess;

    [JsonConstructor]
    public Result(bool isSuccess, string message, ErrorType errorType = ErrorType.None)
    {
        IsSuccess = isSuccess;
        Message = message;
        ErrorType = errorType;
    }

    public static Result Success(string message = "Success") => new(true, message, ErrorType.None);
    public static Result Failure(string message, ErrorType errorType = ErrorType.Validation) => new(false, message, errorType);
}

public class Result<T> : Result
{
    public T? Data { get; init; }

    [JsonConstructor]
    public Result(bool isSuccess, string message, T? data, ErrorType errorType = ErrorType.None)
        : base(isSuccess, message, errorType)
    {
        Data = data;
    }

    public static Result<T> Success(T data, string message = "Success") => new(true, message, data, ErrorType.None);
    public new static Result<T> Failure(string message, ErrorType errorType = ErrorType.Validation) => new(false, message, default, errorType);
}

