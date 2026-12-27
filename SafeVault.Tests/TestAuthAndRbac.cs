using System.IdentityModel.Tokens.Jwt;
using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using NUnit.Framework;
using SafeVault.App.Controllers;
using SafeVault.App.Data;
using SafeVault.App.Models;
using SafeVault.App.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestAuthAndRbac
{
    private const string TestIssuer = "SafeVaultTestIssuer";
    private const string TestAudience = "SafeVaultTestAudience";
    private const string TestSecret = "Unit-Test-Secret-Key-With-At-Least-32-Bytes-Length!";

    private string _tempDbPath = string.Empty;
    private UserRepository _repository = default!;
    private AuthService _authService = default!;

    [SetUp]
    public void SetUp()
    {
        _tempDbPath = Path.Combine(Path.GetTempPath(), $"safevault_auth_{Guid.NewGuid():N}.db");
        _repository = new UserRepository($"Data Source={_tempDbPath}");
        _authService = new AuthService(_repository, TestIssuer, TestAudience, TestSecret);

        _repository.CreateUser(
            "admin_user",
            "admin@safevault.local",
            PasswordHasher.HashPassword("AdminP@ss2026!"),
            AppRoles.Admin);
    }

    [TearDown]
    public void TearDown()
    {
        if (File.Exists(_tempDbPath))
        {
            try { File.Delete(_tempDbPath); } catch { /* ignore file lock on Windows */ }
        }
    }

    [Test]
    public void TestPasswordHashing_SaltsAndVerifiesCorrectly()
    {
        const string password = "MySecurePassword!99";
        var hash1 = PasswordHasher.HashPassword(password);
        var hash2 = PasswordHasher.HashPassword(password);

        // Unique per-user random salt ensures identical passwords produce different hashes
        Assert.That(hash1, Is.Not.EqualTo(hash2));
        Assert.That(PasswordHasher.VerifyPassword(password, hash1), Is.True);
        Assert.That(PasswordHasher.VerifyPassword("WrongPassword!99", hash1), Is.False);
    }

    [Test]
    public void TestRegister_AssignsStandardUserRoleByDefault()
    {
        var result = _authService.Register(new RegisterRequest
        {
            Username = "regular_user",
            Email = "regular@safevault.local",
            Password = "UserP@ss2026!"
        });

        Assert.That(result.Success, Is.True);
        Assert.That(result.Role, Is.EqualTo(AppRoles.User));

        var stored = _repository.GetByUsername("regular_user");
        Assert.That(stored, Is.Not.Null);
        Assert.That(stored!.Role, Is.EqualTo(AppRoles.User));
    }

    [Test]
    public void TestLogin_ValidAndInvalidCredentials()
    {
        var validLogin = _authService.Login(new LoginRequest
        {
            Username = "admin_user",
            Password = "AdminP@ss2026!"
        });

        Assert.That(validLogin.Success, Is.True);
        Assert.That(validLogin.Token, Is.Not.Null.And.Not.Empty);
        Assert.That(validLogin.Role, Is.EqualTo(AppRoles.Admin));

        // Verify JWT contains the Admin role claim
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(validLogin.Token);
        var roleClaim = jwt.Claims.FirstOrDefault(c => c.Type == ClaimTypes.Role)?.Value;
        Assert.That(roleClaim, Is.EqualTo(AppRoles.Admin));

        var invalidLogin = _authService.Login(new LoginRequest
        {
            Username = "admin_user",
            Password = "IncorrectPassword!1"
        });

        Assert.That(invalidLogin.Success, Is.False);
        Assert.That(invalidLogin.Token, Is.Null);
    }

    [Test]
    public void TestRbac_AdminEndpointsRequireAdminRole()
    {
        var dashboardMethod = typeof(VaultController).GetMethod(nameof(VaultController.GetAdminDashboard));
        var searchMethod = typeof(VaultController).GetMethod(nameof(VaultController.SearchUsers));

        Assert.That(dashboardMethod, Is.Not.Null);
        Assert.That(searchMethod, Is.Not.Null);

        var dashboardAuth = dashboardMethod!.GetCustomAttribute<AuthorizeAttribute>();
        var searchAuth = searchMethod!.GetCustomAttribute<AuthorizeAttribute>();

        Assert.That(dashboardAuth?.Roles, Is.EqualTo(AppRoles.Admin));
        Assert.That(searchAuth?.Roles, Is.EqualTo(AppRoles.Admin));
    }
}
