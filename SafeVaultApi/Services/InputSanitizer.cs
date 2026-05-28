using System.Net;
using System.Net.Mail;
using System.Text.RegularExpressions;

namespace SafeVaultApi.Services
{
    public static class InputSanitizer
    {
        // Allow letters, numbers, underscore, dash and dot in usernames; trim and truncate.
        public static string SanitizeUsername(string username)
        {
            if (string.IsNullOrWhiteSpace(username)) return string.Empty;
            username = username.Trim();
            username = Regex.Replace(username, "[^\\w\\-.]", "");
            if (username.Length > 100) username = username.Substring(0, 100);
            return username;
        }

        // Validate and normalize email addresses - return empty string if invalid.
        public static string SanitizeEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email)) return string.Empty;
            email = email.Trim();
            try
            {
                var addr = new MailAddress(email);
                return addr.Address;
            }
            catch
            {
                return string.Empty;
            }
        }

        // HTML-encode any output to prevent XSS when rendering user-provided data.
        public static string EncodeForHtml(string input)
        {
            return WebUtility.HtmlEncode(input ?? string.Empty);
        }
    }
}
