using System.Security.Cryptography;
using Microsoft.Data.Sqlite;

internal static class Database
{
    private static string _connectionString = "";
    private const int PasswordIterations = 210_000;

    public static void Initialize(string filePath)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(filePath)!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = filePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            ForeignKeys = true,
            DefaultTimeout = 10
        }.ToString();

        using var connection = Open();
        var migrateOrganizers = TableExists(connection, "organizers") && !TableExists(connection, "users");
        if (migrateOrganizers)
        {
            using var migration = connection.CreateCommand();
            migration.CommandText = "ALTER TABLE organizers RENAME TO users";
            migration.ExecuteNonQuery();
        }

        var needsAdminMigration = false;
        if (TableExists(connection, "users") && !ColumnExists(connection, "users", "role"))
        {
            using var migration = connection.CreateCommand();
            migration.CommandText = "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'User' CHECK (role IN ('Admin', 'User'))";
            migration.ExecuteNonQuery();
            needsAdminMigration = true;
        }

        using var command = connection.CreateCommand();
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                user_pass_hash TEXT NOT NULL,
                user_email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                role TEXT NOT NULL DEFAULT 'User' CHECK (role IN ('Admin', 'User')),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS games (
                game_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                game_name TEXT NOT NULL,
                game_sports TEXT NOT NULL,
                game_num INTEGER NOT NULL DEFAULT 0 CHECK (game_num BETWEEN 0 AND 128),
                game_mode TEXT NOT NULL CHECK (game_mode IN ('League', 'Knockout', 'Friendly')),
                game_created TEXT NOT NULL,
                game_session TEXT NOT NULL DEFAULT '',
                game_location TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS teams (
                team_id INTEGER PRIMARY KEY AUTOINCREMENT,
                game_id INTEGER NOT NULL REFERENCES games(game_id) ON DELETE CASCADE,
                team_name TEXT NOT NULL COLLATE NOCASE,
                team_coach TEXT NOT NULL DEFAULT '',
                team_email TEXT NOT NULL DEFAULT '',
                team_color TEXT NOT NULL DEFAULT '#367c5a',
                UNIQUE (game_id, team_name)
            );

            CREATE TABLE IF NOT EXISTS players (
                p_id INTEGER PRIMARY KEY AUTOINCREMENT,
                team_id INTEGER NOT NULL REFERENCES teams(team_id) ON DELETE CASCADE,
                p_name TEXT NOT NULL,
                p_number INTEGER NOT NULL CHECK (p_number BETWEEN 1 AND 99),
                UNIQUE (team_id, p_number)
            );

            CREATE TABLE IF NOT EXISTS schedule (
                s_id INTEGER PRIMARY KEY AUTOINCREMENT,
                game_id INTEGER NOT NULL REFERENCES games(game_id) ON DELETE CASCADE,
                home_team_id INTEGER NOT NULL REFERENCES teams(team_id) ON DELETE CASCADE,
                away_team_id INTEGER NOT NULL REFERENCES teams(team_id) ON DELETE CASCADE,
                s_loc TEXT NOT NULL,
                s_date TEXT NOT NULL,
                s_time TEXT NOT NULL,
                s_status TEXT NOT NULL CHECK (s_status IN ('upcoming', 'completed')),
                home_score INTEGER,
                away_score INTEGER,
                CHECK (home_team_id <> away_team_id),
                CHECK (
                    (s_status = 'upcoming' AND home_score IS NULL AND away_score IS NULL) OR
                    (s_status = 'completed' AND home_score BETWEEN 0 AND 99 AND away_score BETWEEN 0 AND 99)
                )
            );

            CREATE INDEX IF NOT EXISTS ix_games_owner ON games(user_id);
            CREATE INDEX IF NOT EXISTS ix_teams_game ON teams(game_id);
            CREATE INDEX IF NOT EXISTS ix_players_team ON players(team_id);
            CREATE INDEX IF NOT EXISTS ix_schedule_game_date ON schedule(game_id, s_date, s_time);

            DROP VIEW IF EXISTS standings;
            CREATE VIEW standings AS
            WITH appearances AS (
                SELECT home_team_id AS team_id, home_score AS goals_for, away_score AS goals_against,
                    CASE WHEN home_score > away_score THEN 1 ELSE 0 END AS won,
                    CASE WHEN home_score = away_score THEN 1 ELSE 0 END AS drawn,
                    CASE WHEN home_score < away_score THEN 1 ELSE 0 END AS lost
                FROM schedule WHERE s_status = 'completed'
                UNION ALL
                SELECT away_team_id AS team_id, away_score AS goals_for, home_score AS goals_against,
                    CASE WHEN away_score > home_score THEN 1 ELSE 0 END AS won,
                    CASE WHEN away_score = home_score THEN 1 ELSE 0 END AS drawn,
                    CASE WHEN away_score < home_score THEN 1 ELSE 0 END AS lost
                FROM schedule WHERE s_status = 'completed'
            ),
            totals AS (
                SELECT team_id, COUNT(*) AS played, SUM(won) AS won, SUM(drawn) AS drawn,
                    SUM(lost) AS lost, SUM(goals_for) AS goals_for,
                    SUM(goals_against) AS goals_against,
                    SUM(won * 3 + drawn) AS points
                FROM appearances GROUP BY team_id
            )
            SELECT games.game_id, games.user_id, teams.team_id, teams.team_name,
                COALESCE(totals.played, 0) AS played,
                COALESCE(totals.won, 0) AS won,
                COALESCE(totals.drawn, 0) AS drawn,
                COALESCE(totals.lost, 0) AS lost,
                COALESCE(totals.goals_for, 0) AS goals_for,
                COALESCE(totals.goals_against, 0) AS goals_against,
                COALESCE(totals.goals_for, 0) - COALESCE(totals.goals_against, 0) AS goal_difference,
                COALESCE(totals.points, 0) AS points
            FROM teams
            JOIN games ON games.game_id = teams.game_id
            LEFT JOIN totals ON totals.team_id = teams.team_id;
            """;
        command.ExecuteNonQuery();

        if (needsAdminMigration)
        {
            using var promote = connection.CreateCommand();
            promote.CommandText = "UPDATE users SET role = 'Admin' WHERE user_id = (SELECT MIN(user_id) FROM users)";
            promote.ExecuteNonQuery();
        }
    }

    private static bool TableExists(SqliteConnection connection, string name)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = $name COLLATE NOCASE";
        command.Parameters.AddWithValue("$name", name);
        return command.ExecuteScalar() is not null;
    }

    private static bool ColumnExists(SqliteConnection connection, string table, string column)
    {
        using var command = connection.CreateCommand();
        command.CommandText = $"PRAGMA table_info({table})";
        using var reader = command.ExecuteReader();
        while (reader.Read())
        {
            if (string.Equals(reader.GetString(1), column, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    public static SqliteConnection Open()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        return connection;
    }

    public static int LastInsertId(SqliteConnection connection)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT last_insert_rowid()";
        return Convert.ToInt32(command.ExecuteScalar());
    }

    public static string HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, PasswordIterations, HashAlgorithmName.SHA256, 32);
        return $"pbkdf2-sha256${PasswordIterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public static bool VerifyPassword(string password, string stored)
    {
        var parts = stored.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256" ||
            !int.TryParse(parts[1], out var iterations) || iterations < 100_000 || iterations > 1_000_000)
        {
            return false;
        }

        try
        {
            var salt = Convert.FromBase64String(parts[2]);
            var expected = Convert.FromBase64String(parts[3]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static void Add(SqliteCommand command, string name, object? value)
    {
        command.Parameters.AddWithValue(name, value ?? DBNull.Value);
    }

    public static int Count(SqliteConnection connection, string table, int? ownerId = null)
    {
        using var command = connection.CreateCommand();
        command.CommandText = table switch
        {
            "users" => "SELECT COUNT(*) FROM users",
            "games" => "SELECT COUNT(*) FROM games WHERE $owner IS NULL OR user_id = $owner",
            "teams" => "SELECT COUNT(*) FROM teams JOIN games USING(game_id) WHERE $owner IS NULL OR games.user_id = $owner",
            "players" => "SELECT COUNT(*) FROM players JOIN teams USING(team_id) JOIN games USING(game_id) WHERE $owner IS NULL OR games.user_id = $owner",
            "upcoming" => "SELECT COUNT(*) FROM schedule JOIN games USING(game_id) WHERE ($owner IS NULL OR games.user_id = $owner) AND s_status = 'upcoming'",
            "completed" => "SELECT COUNT(*) FROM schedule JOIN games USING(game_id) WHERE ($owner IS NULL OR games.user_id = $owner) AND s_status = 'completed'",
            _ => throw new ArgumentOutOfRangeException(nameof(table))
        };
        if (table != "users")
        {
            command.Parameters.AddWithValue("$owner", ownerId is null ? DBNull.Value : ownerId.Value);
        }
        return Convert.ToInt32(command.ExecuteScalar());
    }
}
