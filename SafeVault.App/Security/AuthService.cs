using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using SafeVault.App.Data;
using SafeVault.App.Models;

namespace SafeVault.App.Security;

/// <summary>
/// Handles secure user registration, credential verification,
/// and JWT issuance with embedded RBAC role claims.
/// </summary>
public class AuthService
{
    private readonly UserRepository _repository;
    private readonly string _jwtIssuer;
    private readonly string _jwtAudience;
    private readonly string _jwtSecret;

    public AuthService(UserRepository repository, string jwtIssuer, string jwtAudience, string jwtSecret)
    {
        _repository = repository;
        _jwtIssuer = jwtIssuer;
        _jwtAudience = jwtAudience;
        _jwtSecret = jwtSecret;
    }

    public AuthResult Register(RegisterRequest request)
    {
        if (!InputSanitizer.IsValidUsername(request.Username))
        {
            return new AuthResult
            {
                Success = false,
                Message = "Username must be 3–50 characters and contain only letters, numbers, '.', '_', or '-'."
            };
        }

        if (!InputSanitizer.IsValidEmail(request.Email))
        {
            return new AuthResult
            {
                Success = false,
                Message = "Please provide a valid email address."
            };
        }

        if (!InputSanitizer.IsStrongPassword(request.Password))
        {
            return new AuthResult
            {
                Success = false,
                Message = "Password must be 8–128 characters and include uppercase, lowercase, a digit, and a symbol."
            };
        }

        var cleanUsername = request.Username.Trim();
        var cleanEmail = request.Email.Trim().ToLowerInvariant();

        if (_repository.GetByUsername(cleanUsername) is not null || _repository.GetByEmail(cleanEmail) is not null)
        {
            return new AuthResult
            {
                Success = false,
                Message = "An account with that username or email already exists."
            };
        }

        var passwordHash = PasswordHasher.HashPassword(request.Password);

        // Enforce least privilege: self-registered users are always assigned the standard "User" role
        _repository.CreateUser(cleanUsername, cleanEmail, passwordHash, AppRoles.User);

        return new AuthResult
        {
            Success = true,
            Message = "Registration successful.",
            Role = AppRoles.User
        };
    }

    public AuthResult Login(LoginRequest request)
    {
        if (!InputSanitizer.IsValidUsername(request.Username) || string.IsNullOrEmpty(request.Password))
        {
            return new AuthResult { Success = false, Message = "Invalid username or password." };
        }

        var user = _repository.GetByUsername(request.Username.Trim());
        if (user is null || !PasswordHasher.VerifyPassword(request.Password, user.PasswordHash))
        {
            // Generic error message prevents username enumeration
            return new AuthResult { Success = false, Message = "Invalid username or password." };
        }

        var token = GenerateJwtToken(user);
        return new AuthResult
        {
            Success = true,
            Message = "Authentication successful.",
            Token = token,
            Role = user.Role
        };
    }

    public string GenerateJwtToken(UserRecord user)
    {
        var securityKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_jwtSecret));
        var credentials = new SigningCredentials(securityKey, SecurityAlgorithms.HmacSha256);

        var claims = new[]
        {
            new Claim(JwtRegisteredClaimNames.Sub, user.UserId.ToString()),
            new Claim(ClaimTypes.Name, user.Username),
            new Claim(ClaimTypes.Email, user.Email),
            new Claim(ClaimTypes.Role, user.Role),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
        };

        var token = new JwtSecurityToken(
            issuer: _jwtIssuer,
            audience: _jwtAudience,
            claims: claims,
            expires: DateTime.UtcNow.AddHours(1),
            signingCredentials: credentials);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }
}
