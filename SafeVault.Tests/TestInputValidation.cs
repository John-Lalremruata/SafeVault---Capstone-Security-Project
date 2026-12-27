using NUnit.Framework;
using SafeVault.App.Data;
using SafeVault.App.Models;
using SafeVault.App.Security;

namespace SafeVault.Tests;

[TestFixture]
public class TestInputValidation
{
    private string _tempDbPath = string.Empty;
    private UserRepository _repository = default!;

    [SetUp]
    public void SetUp()
    {
        _tempDbPath = Path.Combine(Path.GetTempPath(), $"safevault_test_{Guid.NewGuid():N}.db");
        _repository = new UserRepository($"Data Source={_tempDbPath}");
        _repository.CreateUser("alice_dev", "alice@safevault.local", PasswordHasher.HashPassword("StrongP@ss1!"), AppRoles.User);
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
    public void TestForSQLInjection_RejectsMaliciousUsernames()
    {
        var payloads = new[]
        {
            "' OR '1'='1",
            "admin'; DROP TABLE Users; --",
            "alice_dev' UNION SELECT * FROM Users --"
        };

        foreach (var payload in payloads)
        {
            Assert.That(InputSanitizer.IsValidUsername(payload), Is.False,
                $"Expected SQLi payload to be rejected: {payload}");
        }
    }

    [Test]
    public void TestForSQLInjection_ParameterizedQueryNeutralizesPayload()
    {
        const string sqliPayload = "' OR '1'='1";

        // Even if called directly, parameterized queries must treat the payload as literal text
        var user = _repository.GetByUsername(sqliPayload);
        Assert.That(user, Is.Null);

        // Verify the Users table was not dropped or bypassed by a stacked query
        _repository.GetByUsername("alice_dev'; DROP TABLE Users; --");
        var legitimateUser = _repository.GetByUsername("alice_dev");
        Assert.That(legitimateUser, Is.Not.Null);
        Assert.That(legitimateUser!.Email, Is.EqualTo("alice@safevault.local"));
    }

    [Test]
    public void TestForXSS_DetectsAndEncodesScriptPayloads()
    {
        const string xssPayload = "<script>alert('XSS')</script>";
        const string eventHandlerPayload = "<img src=x onerror=alert(1)>";

        Assert.That(InputSanitizer.ContainsXssPayload(xssPayload), Is.True);
        Assert.That(InputSanitizer.ContainsXssPayload(eventHandlerPayload), Is.True);
        Assert.That(InputSanitizer.IsValidUsername(xssPayload), Is.False);
        Assert.That(InputSanitizer.IsValidEmail($"user{xssPayload}@example.com"), Is.False);

        var encoded = InputSanitizer.SanitizeForHtmlOutput(xssPayload);
        Assert.That(encoded, Does.Not.Contain("<script>"));
        Assert.That(encoded, Does.Contain("&lt;script&gt;"));
    }

    [Test]
    public void TestValidInput_PassesValidation()
    {
        Assert.That(InputSanitizer.IsValidUsername("jordan.lee_01"), Is.True);
        Assert.That(InputSanitizer.IsValidEmail("jordan.lee@example.com"), Is.True);
        Assert.That(InputSanitizer.IsStrongPassword("V@ultSecure2026!"), Is.True);
    }
}
