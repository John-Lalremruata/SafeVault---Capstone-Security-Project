using System.Net.Mail;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;

namespace SafeVault.App.Security;

/// <summary>
/// Provides strict allow-list input validation and HTML encoding
/// to defend SafeVault against SQL Injection and Cross-Site Scripting (XSS).
/// </summary>
public static partial class InputSanitizer
{
    [GeneratedRegex(@"^[a-zA-Z0-9_.-]{3,50}$", RegexOptions.Compiled)]
    private static partial Regex UsernameRegex();

    [GeneratedRegex(@"<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>|javascript:|on\w+\s*=", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex DangerousXssPattern();

    public static bool IsValidUsername(string? username)
    {
        if (string.IsNullOrWhiteSpace(username)) return false;
        return UsernameRegex().IsMatch(username.Trim());
    }

    public static bool IsValidEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email) || email.Length > 100) return false;
        var trimmed = email.Trim();
        if (DangerousXssPattern().IsMatch(trimmed)) return false;

        try
        {
            var addr = new MailAddress(trimmed);
            return string.Equals(addr.Address, trimmed, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public static bool IsStrongPassword(string? password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < 8 || password.Length > 128)
        {
            return false;
        }

        bool hasUpper = password.Any(char.IsUpper);
        bool hasLower = password.Any(char.IsLower);
        bool hasDigit = password.Any(char.IsDigit);
        bool hasSymbol = password.Any(ch => !char.IsLetterOrDigit(ch));

        return hasUpper && hasLower && hasDigit && hasSymbol;
    }

    /// <summary>
    /// Neutralizes potential XSS payloads by removing control characters
    /// and HTML-encoding special characters (&lt;, &gt;, &quot;, &apos;, &amp;).
    /// </summary>
    public static string SanitizeForHtmlOutput(string? input)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;

        var stripped = new string(input.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return HtmlEncoder.Default.Encode(stripped);
    }

    public static bool ContainsXssPayload(string? input)
    {
        if (string.IsNullOrWhiteSpace(input)) return false;
        return DangerousXssPattern().IsMatch(input);
    }
}
