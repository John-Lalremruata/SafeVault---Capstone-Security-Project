using Microsoft.Data.Sqlite;
using SafeVault.App.Models;

namespace SafeVault.App.Data;

/// <summary>
/// Data access layer using strictly parameterized SQL queries
/// to eliminate SQL Injection vulnerabilities across all CRUD operations.
/// </summary>
public class UserRepository
{
    private readonly string _connectionString;

    public UserRepository(string connectionString)
    {
        _connectionString = connectionString;
        InitializeDatabase();
    }

    private void InitializeDatabase()
    {
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();

        using var command = connection.CreateCommand();
        command.CommandText = @"
            CREATE TABLE IF NOT EXISTS Users (
                UserID INTEGER PRIMARY KEY AUTOINCREMENT,
                Username VARCHAR(100) NOT NULL UNIQUE,
                Email VARCHAR(100) NOT NULL UNIQUE,
                PasswordHash VARCHAR(256) NOT NULL,
                Role VARCHAR(30) NOT NULL DEFAULT 'User',
                CreatedAtUtc TEXT NOT NULL
            );";
        command.ExecuteNonQuery();
    }

    public int CreateUser(string username, string email, string passwordHash, string role = AppRoles.User)
    {
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();

        using var command = connection.CreateCommand();
        command.CommandText = @"
            INSERT INTO Users (Username, Email, PasswordHash, Role, CreatedAtUtc)
            VALUES (@Username, @Email, @PasswordHash, @Role, @CreatedAtUtc);
            SELECT last_insert_rowid();";

        command.Parameters.AddWithValue("@Username", username);
        command.Parameters.AddWithValue("@Email", email);
        command.Parameters.AddWithValue("@PasswordHash", passwordHash);
        command.Parameters.AddWithValue("@Role", role);
        command.Parameters.AddWithValue("@CreatedAtUtc", DateTime.UtcNow.ToString("O"));

        var result = command.ExecuteScalar();
        return Convert.ToInt32(result);
    }

    public UserRecord? GetByUsername(string username)
    {
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();

        using var command = connection.CreateCommand();
        command.CommandText = @"
            SELECT UserID, Username, Email, PasswordHash, Role, CreatedAtUtc
            FROM Users
            WHERE Username = @Username
            LIMIT 1;";
        command.Parameters.AddWithValue("@Username", username);

        using var reader = command.ExecuteReader();
        return reader.Read() ? MapUser(reader) : null;
    }

    public UserRecord? GetByEmail(string email)
    {
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();

        using var command = connection.CreateCommand();
        command.CommandText = @"
            SELECT UserID, Username, Email, PasswordHash, Role, CreatedAtUtc
            FROM Users
            WHERE lower(Email) = lower(@Email)
            LIMIT 1;";
        command.Parameters.AddWithValue("@Email", email);

        using var reader = command.ExecuteReader();
        return reader.Read() ? MapUser(reader) : null;
    }

    public IReadOnlyList<UserRecord> SearchByUsername(string searchTerm)
    {
        var results = new List<UserRecord>();

        using var connection = new SqliteConnection(_connectionString);
        connection.Open();

        using var command = connection.CreateCommand();
        // Parameterized LIKE query prevents SQL injection even in search endpoints
        command.CommandText = @"
            SELECT UserID, Username, Email, PasswordHash, Role, CreatedAtUtc
            FROM Users
            WHERE Username LIKE @SearchPattern
            ORDER BY UserID ASC;";
        command.Parameters.AddWithValue("@SearchPattern", $"%{searchTerm}%");

        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            results.Add(MapUser(reader));
        }

        return results;
    }

    private static UserRecord MapUser(SqliteDataReader reader) => new()
    {
        UserId = reader.GetInt32(0),
        Username = reader.GetString(1),
        Email = reader.GetString(2),
        PasswordHash = reader.GetString(3),
        Role = reader.GetString(4),
        CreatedAtUtc = DateTime.TryParse(reader.GetString(5), out var dt) ? dt : DateTime.UtcNow
    };
}
