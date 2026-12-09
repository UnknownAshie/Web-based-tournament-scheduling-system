using Microsoft.Data.Sqlite;

internal sealed record GameOverview(GameDto Game, List<TeamDto> Teams, List<MatchDto> Matches, List<StandingDto> Standings);

internal static class AppData
{
    public static List<GameDto> Games(SqliteConnection connection, int viewerId)
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT game_id, game_name, game_sports, game_num, game_mode, game_created, game_session, game_location, user_id
            FROM games ORDER BY game_created DESC, game_id DESC
            """;
        using var reader = command.ExecuteReader();
        var games = new List<GameDto>();
        while (reader.Read()) games.Add(ReadGame(reader, viewerId));
        return games;
    }

    public static GameOverview? Overview(SqliteConnection connection, int viewerId, int gameId)
    {
        using var gameCommand = connection.CreateCommand();
        gameCommand.CommandText = """
            SELECT game_id, game_name, game_sports, game_num, game_mode, game_created, game_session, game_location, user_id
            FROM games WHERE game_id = $game
            """;
        gameCommand.Parameters.AddWithValue("$game", gameId);
        using var gameReader = gameCommand.ExecuteReader();
        if (!gameReader.Read()) return null;
        var game = ReadGame(gameReader, viewerId);
        gameReader.Close();

        var teams = new List<TeamDto>();
        using (var teamCommand = connection.CreateCommand())
        {
            teamCommand.CommandText = """
                SELECT team_id, game_id, team_name, team_coach, team_email, team_color
                FROM teams WHERE game_id = $game ORDER BY team_name COLLATE NOCASE
                """;
            teamCommand.Parameters.AddWithValue("$game", gameId);
            using var teamReader = teamCommand.ExecuteReader();
            while (teamReader.Read())
            {
                teams.Add(new TeamDto(
                    teamReader.GetInt32(0),
                    teamReader.GetInt32(1),
                    teamReader.GetString(2),
                    teamReader.GetString(3),
                    teamReader.GetString(4),
                    teamReader.GetString(5),
                    new List<PlayerDto>()));
            }
        }

        for (var index = 0; index < teams.Count; index++)
        {
            var team = teams[index];
            using var playerCommand = connection.CreateCommand();
            playerCommand.CommandText = "SELECT p_id, p_name, p_number FROM players WHERE team_id = $team ORDER BY p_number";
            playerCommand.Parameters.AddWithValue("$team", team.Id);
            using var playerReader = playerCommand.ExecuteReader();
            var players = new List<PlayerDto>();
            while (playerReader.Read())
            {
                players.Add(new PlayerDto(playerReader.GetInt32(0), playerReader.GetString(1), playerReader.GetInt32(2)));
            }
            teams[index] = team with { Players = players };
        }

        var matches = new List<MatchDto>();
        using (var matchCommand = connection.CreateCommand())
        {
            matchCommand.CommandText = """
                SELECT s.s_id, s.game_id, s.home_team_id, home.team_name, home.team_color,
                    s.away_team_id, away.team_name, away.team_color, s.s_date, s.s_time,
                    s.s_loc, s.s_status, s.home_score, s.away_score
                FROM schedule s
                JOIN teams home ON home.team_id = s.home_team_id
                JOIN teams away ON away.team_id = s.away_team_id
                WHERE s.game_id = $game
                ORDER BY s.s_date, s.s_time, s.s_id
                """;
            matchCommand.Parameters.AddWithValue("$game", gameId);
            using var matchReader = matchCommand.ExecuteReader();
            while (matchReader.Read())
            {
                matches.Add(new MatchDto(
                    matchReader.GetInt32(0),
                    matchReader.GetInt32(1),
                    matchReader.GetInt32(2),
                    matchReader.GetString(3),
                    matchReader.GetString(4),
                    matchReader.GetInt32(5),
                    matchReader.GetString(6),
                    matchReader.GetString(7),
                    matchReader.GetString(8),
                    matchReader.GetString(9),
                    matchReader.GetString(10),
                    matchReader.GetString(11),
                    matchReader.IsDBNull(12) ? null : matchReader.GetInt32(12),
                    matchReader.IsDBNull(13) ? null : matchReader.GetInt32(13)));
            }
        }

        var standings = new List<StandingDto>();
        using (var standingsCommand = connection.CreateCommand())
        {
            standingsCommand.CommandText = """
                SELECT team_id, team_name, played, won, drawn, lost, goals_for, goals_against, goal_difference, points
                FROM standings WHERE game_id = $game
                ORDER BY points DESC, goal_difference DESC, goals_for DESC, team_name COLLATE NOCASE
                """;
            standingsCommand.Parameters.AddWithValue("$game", gameId);
            using var standingsReader = standingsCommand.ExecuteReader();
            var position = 1;
            while (standingsReader.Read())
            {
                standings.Add(new StandingDto(
                    position++,
                    standingsReader.GetInt32(0),
                    standingsReader.GetString(1),
                    standingsReader.GetInt32(2),
                    standingsReader.GetInt32(3),
                    standingsReader.GetInt32(4),
                    standingsReader.GetInt32(5),
                    standingsReader.GetInt32(6),
                    standingsReader.GetInt32(7),
                    standingsReader.GetInt32(8),
                    standingsReader.GetInt32(9)));
            }
        }

        return new GameOverview(game, teams, matches, standings);
    }

    public static GameDto ReadGame(SqliteDataReader reader, int viewerId) => new(
        reader.GetInt32(0),
        reader.GetString(1),
        reader.GetString(2),
        reader.GetInt32(3),
        reader.GetString(4),
        reader.GetString(5),
        reader.GetString(6),
        reader.GetString(7),
        reader.GetInt32(8) == viewerId);

    public static bool OwnsGame(SqliteConnection connection, int gameId, int ownerId)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT 1 FROM games WHERE game_id = $game AND user_id = $owner";
        command.Parameters.AddWithValue("$game", gameId);
        command.Parameters.AddWithValue("$owner", ownerId);
        return command.ExecuteScalar() is not null;
    }

    public static int? OwnedGameForTeam(SqliteConnection connection, int teamId, int ownerId)
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT teams.game_id FROM teams JOIN games USING(game_id)
            WHERE teams.team_id = $team AND games.user_id = $owner
            """;
        command.Parameters.AddWithValue("$team", teamId);
        command.Parameters.AddWithValue("$owner", ownerId);
        var result = command.ExecuteScalar();
        return result is null ? null : Convert.ToInt32(result);
    }

    public static int? OwnedGameForPlayer(SqliteConnection connection, int playerId, int ownerId)
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT teams.game_id FROM players
            JOIN teams USING(team_id)
            JOIN games USING(game_id)
            WHERE players.p_id = $player AND games.user_id = $owner
            """;
        command.Parameters.AddWithValue("$player", playerId);
        command.Parameters.AddWithValue("$owner", ownerId);
        var result = command.ExecuteScalar();
        return result is null ? null : Convert.ToInt32(result);
    }

    public static int? OwnedGameForMatch(SqliteConnection connection, int matchId, int ownerId)
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT schedule.game_id FROM schedule JOIN games USING(game_id)
            WHERE schedule.s_id = $match AND games.user_id = $owner
            """;
        command.Parameters.AddWithValue("$match", matchId);
        command.Parameters.AddWithValue("$owner", ownerId);
        var result = command.ExecuteScalar();
        return result is null ? null : Convert.ToInt32(result);
    }
}
