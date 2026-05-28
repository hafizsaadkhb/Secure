using System;
using Microsoft.Data.Sqlite;

namespace SafeVaultApi.Data
{
    public class Database
    {
        private readonly string _connectionString;

        public Database(string connectionString)
        {
            _connectionString = connectionString;
            Initialize();
        }

        private void Initialize()
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = @"
                CREATE TABLE IF NOT EXISTS Users (
                    UserID INTEGER PRIMARY KEY AUTOINCREMENT,
                    Username TEXT,
                    Email TEXT,
                    PasswordHash TEXT,
                    Role TEXT
                );";
            cmd.ExecuteNonQuery();
        }

        // Uses parameterized statements to prevent SQL injection
        public void InsertUser(string username, string email)
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO Users (Username, Email) VALUES ($username, $email);";
            cmd.Parameters.AddWithValue("$username", username ?? string.Empty);
            cmd.Parameters.AddWithValue("$email", email ?? string.Empty);
            cmd.ExecuteNonQuery();
        }

        public void InsertUserWithHash(string username, string email, string passwordHash, string role = "user")
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO Users (Username, Email, PasswordHash, Role) VALUES ($username, $email, $passwordHash, $role);";
            cmd.Parameters.AddWithValue("$username", username ?? string.Empty);
            cmd.Parameters.AddWithValue("$email", email ?? string.Empty);
            cmd.Parameters.AddWithValue("$passwordHash", passwordHash ?? string.Empty);
            cmd.Parameters.AddWithValue("$role", role ?? "user");
            cmd.ExecuteNonQuery();
        }

        public int CountUsersByUsername(string username)
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT COUNT(1) FROM Users WHERE Username = $username;";
            cmd.Parameters.AddWithValue("$username", username ?? string.Empty);
            var result = cmd.ExecuteScalar();
            return Convert.ToInt32(result);
        }

        public string? GetPasswordHashByUsername(string username)
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT PasswordHash FROM Users WHERE Username = $username LIMIT 1;";
            cmd.Parameters.AddWithValue("$username", username ?? string.Empty);
            var val = cmd.ExecuteScalar();
            return val == null || val == DBNull.Value ? null : val.ToString();
        }

        public string? GetRoleByUsername(string username)
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT Role FROM Users WHERE Username = $username LIMIT 1;";
            cmd.Parameters.AddWithValue("$username", username ?? string.Empty);
            var val = cmd.ExecuteScalar();
            return val == null || val == DBNull.Value ? null : val.ToString();
        }

        public bool UsersTableExists()
        {
            using var conn = new SqliteConnection(_connectionString);
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table' AND name='Users';";
            var val = cmd.ExecuteScalar();
            return val != null;
        }
    }
}
