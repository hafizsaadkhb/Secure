using SafeVaultApi.Data;

namespace SafeVaultApi.Services
{
    public static class RegistrationService
    {
        // Registers a user, enforcing that the assigned role is always "user".
        // Returns the assigned role on success, or null on failure (invalid data or duplicate username).
        public static string? RegisterUser(Database db, string usernameRaw, string emailRaw, string password)
        {
            var username = InputSanitizer.SanitizeUsername(usernameRaw);
            var email = InputSanitizer.SanitizeEmail(emailRaw);

            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(email))
                return null;
            if (string.IsNullOrWhiteSpace(password))
                return null;
            if (db.CountUsersByUsername(username) > 0)
                return null; // duplicate username

            var hash = AuthenticationService.HashPassword(password);
            var assignedRole = "user"; // enforce non-admin registration
            db.InsertUserWithHash(username, email, hash, assignedRole);
            return assignedRole;
        }
    }
}
