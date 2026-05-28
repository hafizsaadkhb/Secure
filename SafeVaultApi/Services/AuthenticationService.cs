using SafeVaultApi.Data;

namespace SafeVaultApi.Services
{
    public static class AuthenticationService
    {
        public static string HashPassword(string password)
        {
            return BCrypt.Net.BCrypt.HashPassword(password, workFactor: 12);
        }

        public static bool VerifyPassword(string password, string hash)
        {
            if (string.IsNullOrEmpty(hash)) return false;
            return BCrypt.Net.BCrypt.Verify(password, hash);
        }

        // Returns the user's role on successful authentication, otherwise null
        public static string? Authenticate(Database db, string username, string password)
        {
            var hash = db.GetPasswordHashByUsername(username);
            if (string.IsNullOrEmpty(hash)) return null;
            if (!VerifyPassword(password, hash)) return null;
            return db.GetRoleByUsername(username);
        }
    }
}
