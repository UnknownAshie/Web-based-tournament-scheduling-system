using System.Globalization;
using System.Net.Mail;
using System.Security.Claims;
using System.Text.RegularExpressions;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Data.Sqlite;

var serverRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", ".."));
var siteRoot = Path.GetFullPath(Path.Combine(serverRoot, ".."));
var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = serverRoot,
    WebRootPath = siteRoot
});
builder.WebHost.UseUrls("http://localhost:5080");

var databasePath = Environment.GetEnvironmentVariable("TOURNAMENT_DB_PATH");
if (string.IsNullOrWhiteSpace(databasePath))
{
    databasePath = Path.Combine(builder.Environment.ContentRootPath, "data", "tournament.db");
}
Database.Initialize(databasePath);

builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-CSRF-TOKEN";
    options.Cookie.Name = "fieldhouse.csrf";
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
});
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "fieldhouse.admin";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
        options.SlidingExpiration = true;
        options.Events.OnRedirectToLogin = context =>
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return context.Response.WriteAsJsonAsync(new ApiError("Sign in to continue."));
        };
        options.Events.OnRedirectToAccessDenied = context =>
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return context.Response.WriteAsJsonAsync(new ApiError("You do not have permission to do that."));
        };
        options.Events.OnValidatePrincipal = context =>
        {
            var userId = context.Principal?.FindFirstValue(ClaimTypes.NameIdentifier);
            if (!int.TryParse(userId, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedUserId))
            {
                context.RejectPrincipal();
                return Task.CompletedTask;
            }

            using var connection = Database.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "SELECT user_name, user_email, role FROM users WHERE user_id = $id";
            command.Parameters.AddWithValue("$id", parsedUserId);
            using var reader = command.ExecuteReader();
            if (!reader.Read())
            {
                context.RejectPrincipal();
                return Task.CompletedTask;
            }

            var userName = reader.GetString(0);
            var email = reader.GetString(1);
            var role = reader.GetString(2);
            reader.Close();
            if (context.Principal!.Identity?.Name != userName ||
                context.Principal.FindFirstValue(ClaimTypes.Email) != email ||
                context.Principal.IsInRole(role) is false)
            {
                var claims = new[]
                {
                    new Claim(ClaimTypes.NameIdentifier, parsedUserId.ToString(CultureInfo.InvariantCulture)),
                    new Claim(ClaimTypes.Name, userName),
                    new Claim(ClaimTypes.Email, email),
                    new Claim(ClaimTypes.Role, role)
                };
                context.ReplacePrincipal(new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme)));
                context.ShouldRenew = true;
            }
            return Task.CompletedTask;
        };
    });
builder.Services.AddAuthorization();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("login", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString() ?? "local",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 8,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true
            }));
});

var app = builder.Build();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.Use(async (context, next) =>
{
    if (HttpMethods.IsGet(context.Request.Method) ||
        HttpMethods.IsHead(context.Request.Method) ||
        HttpMethods.IsOptions(context.Request.Method))
    {
        await next();
        return;
    }

    try
    {
        await context.RequestServices.GetRequiredService<IAntiforgery>().ValidateRequestAsync(context);
    }
    catch (AntiforgeryValidationException)
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        await context.Response.WriteAsJsonAsync(new ApiError("Refresh the page and try again."));
        return;
    }

    await next();
});

app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/server") ||
        context.Request.Path.StartsWithSegments("/data") ||
        context.Request.Path.StartsWithSegments("/obj") ||
        context.Request.Path.StartsWithSegments("/bin"))
    {
        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return;
    }
    await next();
});
app.UseDefaultFiles();
app.UseStaticFiles();

app.MapGet("/api/csrf", (HttpContext context, IAntiforgery antiforgery) =>
{
    var tokens = antiforgery.GetAndStoreTokens(context);
    return Results.Json(new { token = tokens.RequestToken });
});

app.MapGet("/api/auth/status", (HttpContext context) =>
{
    using var connection = Database.Open();
    var setupRequired = Database.Count(connection, "users") == 0;
    var userId = context.User.FindFirstValue(ClaimTypes.NameIdentifier);
    return Results.Json(new
    {
        setupRequired,
        authenticated = userId is not null,
        user = userId is null ? null : new
        {
            id = userId,
            name = context.User.Identity?.Name ?? "",
            email = context.User.FindFirstValue(ClaimTypes.Email) ?? "",
            role = context.User.FindFirstValue(ClaimTypes.Role) ?? "User"
        }
    });
});

app.MapPost("/api/auth/bootstrap", async (BootstrapRequest request, HttpContext context) =>
{
    var userName = request.UserName?.Trim() ?? "";
    var email = request.Email?.Trim() ?? "";
    var password = request.Password ?? "";
    if (!IsValidUserName(userName) || !IsValidEmail(email) || !IsValidPassword(password))
    {
        return Results.BadRequest(new ApiError("Use a 3–32 character username, a valid email, and a password of at least 12 characters."));
    }

    using var connection = Database.Open();
    using var transaction = connection.BeginTransaction();
    using (var count = connection.CreateCommand())
    {
        count.Transaction = transaction;
        count.CommandText = "SELECT COUNT(*) FROM users";
        if (Convert.ToInt32(count.ExecuteScalar()) > 0)
        {
            return Results.Conflict(new ApiError("The administrator account has already been created. Sign in instead."));
        }
    }

    int userId;
    try
    {
        using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO users (user_name, user_pass_hash, user_email, role, created_at)
            VALUES ($name, $password, $email, 'Admin', $created)
            """;
        insert.Parameters.AddWithValue("$name", userName);
        insert.Parameters.AddWithValue("$password", Database.HashPassword(password));
        insert.Parameters.AddWithValue("$email", email);
        insert.Parameters.AddWithValue("$created", DateTimeOffset.UtcNow.ToString("O"));
        insert.ExecuteNonQuery();
        userId = Database.LastInsertId(connection);
        transaction.Commit();
    }
    catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
    {
        return Results.Conflict(new ApiError("That username or email is already in use."));
    }

    await SignIn(context, userId, userName, email, "Admin");
    return Results.Ok(new { user = new { id = userId, name = userName, email, role = "Admin" } });
}).RequireRateLimiting("login");

app.MapPost("/api/auth/register", async (RegisterRequest request, HttpContext context) =>
{
    var userName = request.UserName?.Trim() ?? "";
    var email = request.Email?.Trim() ?? "";
    var password = request.Password ?? "";
    if (!IsValidUserName(userName) || !IsValidEmail(email) || !IsValidPassword(password))
    {
        return Results.BadRequest(new ApiError("Use a 3–32 character username, a valid email, and a password of at least 12 characters."));
    }

    using var connection = Database.Open();
    using var transaction = connection.BeginTransaction();
    using (var adminCount = connection.CreateCommand())
    {
        adminCount.Transaction = transaction;
        adminCount.CommandText = "SELECT COUNT(*) FROM users WHERE role = 'Admin'";
        if (Convert.ToInt32(adminCount.ExecuteScalar()) == 0)
        {
            return Results.Conflict(new ApiError("Complete administrator setup before creating user accounts."));
        }
    }

    try
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO users (user_name, user_pass_hash, user_email, role, created_at)
            VALUES ($name, $password, $email, 'User', $created)
            """;
        command.Parameters.AddWithValue("$name", userName);
        command.Parameters.AddWithValue("$password", Database.HashPassword(password));
        command.Parameters.AddWithValue("$email", email);
        command.Parameters.AddWithValue("$created", DateTimeOffset.UtcNow.ToString("O"));
        command.ExecuteNonQuery();
        var userId = Database.LastInsertId(connection);
        transaction.Commit();
        await SignIn(context, userId, userName, email, "User");
        return Results.Ok(new { user = new { id = userId, name = userName, email, role = "User" } });
    }
    catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
    {
        return Results.Conflict(new ApiError("That username or email is already in use."));
    }
}).RequireRateLimiting("login");

app.MapPost("/api/auth/login", async (LoginRequest request, HttpContext context) =>
{
    var identity = request.Identity?.Trim() ?? "";
    var password = request.Password ?? "";
    using var connection = Database.Open();
    using var command = connection.CreateCommand();
    command.CommandText = """
        SELECT user_id, user_name, user_email, user_pass_hash, role
        FROM users WHERE user_name = $identity COLLATE NOCASE OR user_email = $identity COLLATE NOCASE
        LIMIT 1
        """;
    command.Parameters.AddWithValue("$identity", identity);
    using var reader = command.ExecuteReader();
    if (!reader.Read() || !Database.VerifyPassword(password, reader.GetString(3)))
    {
        return Results.Json(new ApiError("Username/email or password is incorrect."), statusCode: StatusCodes.Status401Unauthorized);
    }

    var userId = reader.GetInt32(0);
    var userName = reader.GetString(1);
    var email = reader.GetString(2);
    var role = reader.GetString(4);
    reader.Close();
    await SignIn(context, userId, userName, email, role);
    return Results.Ok(new { user = new { id = userId, name = userName, email, role } });
}).RequireRateLimiting("login");

app.MapPost("/api/auth/logout", async (HttpContext context) =>
{
    await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Ok(new { signedOut = true });
}).RequireAuthorization();

var admin = app.MapGroup("/api/admin").RequireAuthorization();
var accountAdmin = app.MapGroup("/api/admin/accounts").RequireAuthorization(policy => policy.RequireRole("Admin"));

accountAdmin.MapGet("", () =>
{
    using var connection = Database.Open();
    using var command = connection.CreateCommand();
    command.CommandText = "SELECT user_id AS id, user_name AS name, user_email AS email, role, created_at AS createdAt FROM users ORDER BY user_id";
    using var reader = command.ExecuteReader();
    var users = new List<object>();
    while (reader.Read())
    {
        users.Add(new
        {
            id = reader.GetInt32(0),
            name = reader.GetString(1),
            email = reader.GetString(2),
            role = reader.GetString(3),
            createdAt = reader.GetString(4)
        });
    }
    return Results.Json(users);
});

accountAdmin.MapPut("/{userId:int}", async (int userId, UserUpdateRequest request, HttpContext context) =>
{
    var userName = request.UserName?.Trim() ?? "";
    var email = request.Email?.Trim() ?? "";
    var password = request.Password ?? "";
    if (!IsValidUserName(userName) || !IsValidEmail(email) ||
        (password.Length > 0 && !IsValidPassword(password)))
    {
        return Results.BadRequest(new ApiError("Use a 3–32 character username, a valid email, and an optional password of at least 12 characters."));
    }

    using var connection = Database.Open();
    using var command = connection.CreateCommand();
    command.CommandText = password.Length > 0
        ? "UPDATE users SET user_name = $name, user_email = $email, user_pass_hash = $password WHERE user_id = $id"
        : "UPDATE users SET user_name = $name, user_email = $email WHERE user_id = $id";
    command.Parameters.AddWithValue("$name", userName);
    command.Parameters.AddWithValue("$email", email);
    if (password.Length > 0) command.Parameters.AddWithValue("$password", Database.HashPassword(password));
    command.Parameters.AddWithValue("$id", userId);
    try
    {
        if (command.ExecuteNonQuery() == 0) return Results.NotFound(new ApiError("Account not found."));
    }
    catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
    {
        return Results.Conflict(new ApiError("That username or email is already in use."));
    }

    if (userId == OwnerId(context))
    {
        await SignIn(context, userId, userName, email, "Admin");
    }
    return Results.NoContent();
});

accountAdmin.MapDelete("/{userId:int}", (int userId, HttpContext context) =>
{
    if (userId == OwnerId(context)) return Results.Conflict(new ApiError("You cannot delete the account you are currently using."));

    using var connection = Database.Open();
    using var transaction = connection.BeginTransaction();
    using var account = connection.CreateCommand();
    account.Transaction = transaction;
    account.CommandText = "SELECT role FROM users WHERE user_id = $id";
    account.Parameters.AddWithValue("$id", userId);
    var role = account.ExecuteScalar() as string;
    if (role is null) return Results.NotFound(new ApiError("Account not found."));

    if (role == "Admin")
    {
        using var count = connection.CreateCommand();
        count.Transaction = transaction;
        count.CommandText = "SELECT COUNT(*) FROM users WHERE role = 'Admin'";
        if (Convert.ToInt32(count.ExecuteScalar()) <= 1)
        {
            return Results.Conflict(new ApiError("The last administrator account cannot be deleted."));
        }
    }

    using var delete = connection.CreateCommand();
    delete.Transaction = transaction;
    delete.CommandText = "DELETE FROM users WHERE user_id = $id";
    delete.Parameters.AddWithValue("$id", userId);
    delete.ExecuteNonQuery();
    transaction.Commit();
    return Results.NoContent();
});

admin.MapGet("/dashboard", (HttpContext context) =>
{
    using var connection = Database.Open();
    return Results.Json(new
    {
        tournaments = Database.Count(connection, "games"),
        teams = Database.Count(connection, "teams"),
        players = Database.Count(connection, "players"),
        upcomingMatches = Database.Count(connection, "upcoming"),
        completedMatches = Database.Count(connection, "completed")
    });
});

admin.MapGet("/games", (HttpContext context) =>
{
    using var connection = Database.Open();
    return Results.Json(AppData.Games(connection, OwnerId(context)));
});

admin.MapPost("/games", (GameRequest request, HttpContext context) =>
{
    if (!TryValidateGame(request, out var error)) return Results.BadRequest(new ApiError(error));
    using var connection = Database.Open();
    using var command = connection.CreateCommand();
    command.CommandText = """
        INSERT INTO games (user_id, game_name, game_sports, game_num, game_mode, game_created, game_session, game_location)
        VALUES ($owner, $name, $sport, $maxTeams, $mode, $created, $session, $location)
        """;
    command.Parameters.AddWithValue("$owner", OwnerId(context));
    AddGameParameters(command, request);
    command.Parameters.AddWithValue("$created", DateTimeOffset.UtcNow.ToString("O"));
    command.ExecuteNonQuery();
    var gameId = Database.LastInsertId(connection);
    return Results.Json(new { id = gameId }, statusCode: StatusCodes.Status201Created);
});

admin.MapPut("/games/{gameId:int}", (int gameId, GameRequest request, HttpContext context) =>
{
    if (!TryValidateGame(request, out var error)) return Results.BadRequest(new ApiError(error));
    using var connection = Database.Open();
    if (!AppData.OwnsGame(connection, gameId, OwnerId(context))) return Results.NotFound(new ApiError("Tournament not found."));
    using var command = connection.CreateCommand();
    command.CommandText = """
        UPDATE games SET game_name = $name, game_sports = $sport, game_num = $maxTeams,
            game_mode = $mode, game_session = $session, game_location = $location
        WHERE game_id = $game AND user_id = $owner
        """;
    AddGameParameters(command, request);
    command.Parameters.AddWithValue("$game", gameId);
    command.Parameters.AddWithValue("$owner", OwnerId(context));
    command.ExecuteNonQuery();
    return Results.NoContent();
});

admin.MapDelete("/games/{gameId:int}", (int gameId, HttpContext context) =>
{
    using var connection = Database.Open();
    using var command = connection.CreateCommand();
    command.CommandText = "DELETE FROM games WHERE game_id = $game AND user_id = $owner";
    command.Parameters.AddWithValue("$game", gameId);
    command.Parameters.AddWithValue("$owner", OwnerId(context));
    if (command.ExecuteNonQuery() == 0) return Results.NotFound(new ApiError("Tournament not found."));
    return Results.NoContent();
});

admin.MapGet("/games/{gameId:int}/overview", (int gameId, HttpContext context) =>
{
    using var connection = Database.Open();
    var overview = AppData.Overview(connection, OwnerId(context), gameId);
    return overview is null ? Results.NotFound(new ApiError("Tournament not found.")) : Results.Json(overview);
});

admin.MapPost("/games/{gameId:int}/teams", (int gameId, TeamRequest request, HttpContext context) =>
{
    if (!TryValidateTeam(request, out var error)) return Results.BadRequest(new ApiError(error));
    using var connection = Database.Open();
    var ownerId = OwnerId(context);
    if (!AppData.OwnsGame(connection, gameId, ownerId)) return Results.NotFound(new ApiError("Tournament not found."));
    using var cap = connection.CreateCommand();
    cap.CommandText = """
        SELECT game_num, (SELECT COUNT(*) FROM teams WHERE game_id = games.game_id)
        FROM games WHERE game_id = $game AND user_id = $owner
        """;
    cap.Parameters.AddWithValue("$game", gameId);
    cap.Parameters.AddWithValue("$owner", ownerId);
    using var capReader = cap.ExecuteReader();
    capReader.Read();
    var maxTeams = capReader.GetInt32(0);
    var currentTeams = capReader.GetInt32(1);
    capReader.Close();
    if (maxTeams > 0 && currentTeams >= maxTeams) return Results.Conflict(new ApiError("This tournament has reached its team limit."));

    try
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO teams (game_id, team_name, team_coach, team_email, team_color)
            VALUES ($game, $name, $coach, $email, $color)
            """;
        command.Parameters.AddWithValue("$game", gameId);
        AddTeamParameters(command, request);
        command.ExecuteNonQuery();
        return Results.Json(new { id = Database.LastInsertId(connection) }, statusCode: StatusCodes.Status201Created);
    }
    catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
    {
        return Results.Conflict(new ApiError("A team with that name is already registered."));
    }
});

admin.MapPut("/teams/{teamId:int}", (int teamId, TeamRequest request, HttpContext context) =>
{
    if (!TryValidateTeam(request, out var error)) return Results.BadRequest(new ApiError(error));
    using var connection = Database.Open();
    var ownerId = OwnerId(context);
    if (AppData.OwnedGameForTeam(connection, teamId, ownerId) is null) return Results.NotFound(new ApiError("Team not found."));
    try
    {
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE teams SET team_name = $name, team_coach = $coach, team_email = $email, team_color = $color
            WHERE team_id = $team
            """;
        command.Parameters.AddWithValue("$team", teamId);
        AddTeamParameters(command, request);
        command.ExecuteNonQuery();
        return Results.NoContent();
    }
    catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
    {
        return Results.Conflict(new ApiError("A team with that name is already registered in this tournament."));
    }
});

admin.MapDelete("/teams/{teamId:int}", (int teamId, HttpContext context) =>
{
    using var connection = Database.Open();
    if (AppData.OwnedGameForTeam(connection, teamId, OwnerId(context)) is null) return Results.NotFound(new ApiError("Team not found."));
    using var command = connection.CreateCommand();
    command.CommandText = "DELETE FROM teams WHERE team_id = $team";
    command.Parameters.AddWithValue("$team", teamId);
    command.ExecuteNonQuery();
    return Results.NoContent();
});

admin.MapPost("/teams/{teamId:int}/players", (int teamId, PlayerRequest request, HttpContext context) =>
{
    var name = request.Name?.Trim() ?? "";
    if (name.Length is < 1 or > 70 || request.Number is < 1 or > 99)
    {
        return Results.BadRequest(new ApiError("Enter a player name and a jersey number from 1 to 99."));
    }
    using var connection = Database.Open();
    if (AppData.OwnedGameForTeam(connection, teamId, OwnerId(context)) is null) return Results.NotFound(new ApiError("Team not found."));
    try
    {
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO players (team_id, p_name, p_number) VALUES ($team, $name, $number)";
        command.Parameters.AddWithValue("$team", teamId);
        command.Parameters.AddWithValue("$name", name);
        command.Parameters.AddWithValue("$number", request.Number);
        command.ExecuteNonQuery();
        return Results.Json(new { id = Database.LastInsertId(connection) }, statusCode: StatusCodes.Status201Created);
    }
    catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
    {
        return Results.Conflict(new ApiError("That jersey number is already assigned in this team."));
    }
});

admin.MapDelete("/players/{playerId:int}", (int playerId, HttpContext context) =>
{
    using var connection = Database.Open();
    if (AppData.OwnedGameForPlayer(connection, playerId, OwnerId(context)) is null) return Results.NotFound(new ApiError("Player not found."));
    using var command = connection.CreateCommand();
    command.CommandText = "DELETE FROM players WHERE p_id = $player";
    command.Parameters.AddWithValue("$player", playerId);
    command.ExecuteNonQuery();
    return Results.NoContent();
});

admin.MapPost("/games/{gameId:int}/matches", (int gameId, MatchRequest request, HttpContext context) =>
    SaveMatch(connection: Database.Open(), ownerId: OwnerId(context), gameId, matchId: null, request));

admin.MapPut("/matches/{matchId:int}", (int matchId, MatchRequest request, HttpContext context) =>
{
    var connection = Database.Open();
    var gameId = AppData.OwnedGameForMatch(connection, matchId, OwnerId(context));
    if (gameId is null)
    {
        connection.Dispose();
        return Results.NotFound(new ApiError("Match not found."));
    }
    return SaveMatch(connection, OwnerId(context), gameId.Value, matchId, request);
});

admin.MapDelete("/matches/{matchId:int}", (int matchId, HttpContext context) =>
{
    using var connection = Database.Open();
    if (AppData.OwnedGameForMatch(connection, matchId, OwnerId(context)) is null) return Results.NotFound(new ApiError("Match not found."));
    using var command = connection.CreateCommand();
    command.CommandText = "DELETE FROM schedule WHERE s_id = $match";
    command.Parameters.AddWithValue("$match", matchId);
    command.ExecuteNonQuery();
    return Results.NoContent();
});

admin.MapPost("/games/{gameId:int}/round-robin", (int gameId, HttpContext context) =>
{
    using var connection = Database.Open();
    var ownerId = OwnerId(context);
    if (!AppData.OwnsGame(connection, gameId, ownerId)) return Results.NotFound(new ApiError("Tournament not found."));
    var teamIds = new List<int>();
    using (var teamsCommand = connection.CreateCommand())
    {
        teamsCommand.CommandText = "SELECT team_id FROM teams WHERE game_id = $game ORDER BY team_id";
        teamsCommand.Parameters.AddWithValue("$game", gameId);
        using var reader = teamsCommand.ExecuteReader();
        while (reader.Read()) teamIds.Add(reader.GetInt32(0));
    }
    if (teamIds.Count < 2) return Results.BadRequest(new ApiError("Add at least two teams before generating fixtures."));

    var existing = new HashSet<string>();
    using (var existingCommand = connection.CreateCommand())
    {
        existingCommand.CommandText = "SELECT home_team_id, away_team_id FROM schedule WHERE game_id = $game";
        existingCommand.Parameters.AddWithValue("$game", gameId);
        using var reader = existingCommand.ExecuteReader();
        while (reader.Read()) existing.Add(PairKey(reader.GetInt32(0), reader.GetInt32(1)));
    }

    var added = 0;
    using var transaction = connection.BeginTransaction();
    for (var homeIndex = 0; homeIndex < teamIds.Count; homeIndex++)
    {
        for (var awayIndex = homeIndex + 1; awayIndex < teamIds.Count; awayIndex++)
        {
            var homeTeamId = teamIds[homeIndex];
            var awayTeamId = teamIds[awayIndex];
            if (!existing.Add(PairKey(homeTeamId, awayTeamId))) continue;
            using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO schedule (game_id, home_team_id, away_team_id, s_loc, s_date, s_time, s_status)
                VALUES ($game, $home, $away, $location, $date, $time, 'upcoming')
                """;
            insert.Parameters.AddWithValue("$game", gameId);
            insert.Parameters.AddWithValue("$home", homeTeamId);
            insert.Parameters.AddWithValue("$away", awayTeamId);
            insert.Parameters.AddWithValue("$location", "");
            insert.Parameters.AddWithValue("$date", DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1 + added * 2).ToString("yyyy-MM-dd"));
            insert.Parameters.AddWithValue("$time", added % 2 == 0 ? "17:00" : "18:30");
            insert.ExecuteNonQuery();
            added++;
        }
    }
    transaction.Commit();
    return Results.Ok(new { added });
});

app.MapFallbackToFile("index.html");
app.Run();

static IResult SaveMatch(SqliteConnection connection, int ownerId, int gameId, int? matchId, MatchRequest request)
{
    using (connection)
    {
        if (!AppData.OwnsGame(connection, gameId, ownerId)) return Results.NotFound(new ApiError("Tournament not found."));
        if (!TryValidateMatch(connection, gameId, matchId, request, out var error)) return Results.BadRequest(new ApiError(error));

        using var duplicate = connection.CreateCommand();
        duplicate.CommandText = """
            SELECT COUNT(*) FROM schedule
            WHERE game_id = $game AND s_date = $date AND s_time = $time AND s_id <> $match
                AND (home_team_id IN ($home, $away) OR away_team_id IN ($home, $away))
            """;
        duplicate.Parameters.AddWithValue("$game", gameId);
        duplicate.Parameters.AddWithValue("$date", request.Date);
        duplicate.Parameters.AddWithValue("$time", request.Time);
        duplicate.Parameters.AddWithValue("$match", matchId ?? 0);
        duplicate.Parameters.AddWithValue("$home", request.HomeTeamId);
        duplicate.Parameters.AddWithValue("$away", request.AwayTeamId);
        if (Convert.ToInt32(duplicate.ExecuteScalar()) > 0) return Results.Conflict(new ApiError("One of these teams already has a match at that time."));

        using var command = connection.CreateCommand();
        if (matchId is null)
        {
            command.CommandText = """
                INSERT INTO schedule (game_id, home_team_id, away_team_id, s_loc, s_date, s_time, s_status, home_score, away_score)
                VALUES ($game, $home, $away, $location, $date, $time, $status, $homeScore, $awayScore)
                """;
        }
        else
        {
            command.CommandText = """
                UPDATE schedule SET home_team_id = $home, away_team_id = $away, s_loc = $location,
                    s_date = $date, s_time = $time, s_status = $status, home_score = $homeScore, away_score = $awayScore
                WHERE s_id = $match AND game_id = $game
                """;
            command.Parameters.AddWithValue("$match", matchId.Value);
        }
        command.Parameters.AddWithValue("$game", gameId);
        command.Parameters.AddWithValue("$home", request.HomeTeamId);
        command.Parameters.AddWithValue("$away", request.AwayTeamId);
        command.Parameters.AddWithValue("$location", request.Venue.Trim());
        command.Parameters.AddWithValue("$date", request.Date);
        command.Parameters.AddWithValue("$time", request.Time);
        command.Parameters.AddWithValue("$status", request.Status);
        command.Parameters.AddWithValue("$homeScore", request.HomeScore is null ? DBNull.Value : request.HomeScore.Value);
        command.Parameters.AddWithValue("$awayScore", request.AwayScore is null ? DBNull.Value : request.AwayScore.Value);
        command.ExecuteNonQuery();
        return matchId is null
            ? Results.Json(new { id = Database.LastInsertId(connection) }, statusCode: StatusCodes.Status201Created)
            : Results.NoContent();
    }
}

static async Task SignIn(HttpContext context, int userId, string userName, string email, string role)
{
    var claims = new[]
    {
        new Claim(ClaimTypes.NameIdentifier, userId.ToString(CultureInfo.InvariantCulture)),
        new Claim(ClaimTypes.Name, userName),
        new Claim(ClaimTypes.Email, email),
        new Claim(ClaimTypes.Role, role)
    };
    var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    await context.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));
}

static int OwnerId(HttpContext context) =>
    int.Parse(context.User.FindFirstValue(ClaimTypes.NameIdentifier)!, CultureInfo.InvariantCulture);

static bool IsValidUserName(string value) =>
    value.Length is >= 3 and <= 32 && Regex.IsMatch(value, "^[a-zA-Z0-9._-]+$", RegexOptions.CultureInvariant);

static bool IsValidPassword(string value) =>
    value.Length is >= 12 and <= 128;

static bool IsValidEmail(string value) =>
    value.Length <= 254 && MailAddress.TryCreate(value, out var parsed) && parsed.Address == value;

static bool TryValidateGame(GameRequest request, out string error)
{
    if ((request.Name?.Trim().Length ?? 0) is < 2 or > 100)
    {
        error = "Tournament name must be between 2 and 100 characters.";
        return false;
    }
    if ((request.Sport?.Trim().Length ?? 0) is < 2 or > 50)
    {
        error = "Enter a sport name between 2 and 50 characters.";
        return false;
    }
    if (request.MaxTeams is < 0 or > 128)
    {
        error = "Maximum teams must be 0 (unlimited) or between 2 and 128.";
        return false;
    }
    if (request.Mode is not ("League" or "Knockout" or "Friendly"))
    {
        error = "Choose League, Knockout, or Friendly tournament mode.";
        return false;
    }
    if ((request.Session?.Length ?? 0) > 60 || (request.Location?.Length ?? 0) > 120)
    {
        error = "Season and location are too long.";
        return false;
    }
    error = "";
    return true;
}

static void AddGameParameters(SqliteCommand command, GameRequest request)
{
    command.Parameters.AddWithValue("$name", request.Name.Trim());
    command.Parameters.AddWithValue("$sport", request.Sport.Trim());
    command.Parameters.AddWithValue("$maxTeams", request.MaxTeams);
    command.Parameters.AddWithValue("$mode", request.Mode);
    command.Parameters.AddWithValue("$session", (request.Session ?? "").Trim());
    command.Parameters.AddWithValue("$location", (request.Location ?? "").Trim());
}

static bool TryValidateTeam(TeamRequest request, out string error)
{
    if ((request.Name?.Trim().Length ?? 0) is < 2 or > 70)
    {
        error = "Team name must be between 2 and 70 characters.";
        return false;
    }
    if ((request.Coach?.Length ?? 0) > 70 || (request.Email?.Length ?? 0) > 254)
    {
        error = "Coach name or team email is too long.";
        return false;
    }
    if (!string.IsNullOrWhiteSpace(request.Email) && !IsValidEmail(request.Email.Trim()))
    {
        error = "Enter a valid team contact email.";
        return false;
    }
    if (!Regex.IsMatch(request.Color ?? "", "^#[0-9a-fA-F]{6}$", RegexOptions.CultureInvariant))
    {
        error = "Choose a valid team color.";
        return false;
    }
    error = "";
    return true;
}

static void AddTeamParameters(SqliteCommand command, TeamRequest request)
{
    command.Parameters.AddWithValue("$name", request.Name.Trim());
    command.Parameters.AddWithValue("$coach", (request.Coach ?? "").Trim());
    command.Parameters.AddWithValue("$email", (request.Email ?? "").Trim());
    command.Parameters.AddWithValue("$color", request.Color);
}

static bool TryValidateMatch(SqliteConnection connection, int gameId, int? matchId, MatchRequest request, out string error)
{
    if (request.HomeTeamId == request.AwayTeamId)
    {
        error = "Choose two different teams.";
        return false;
    }
    if (request.Status is not ("upcoming" or "completed"))
    {
        error = "Choose Upcoming or Completed match status.";
        return false;
    }
    if (!DateOnly.TryParseExact(request.Date, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
    {
        error = "Enter a valid match date.";
        return false;
    }
    if (!TimeOnly.TryParseExact(request.Time, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
    {
        error = "Enter a valid match time.";
        return false;
    }
    if ((request.Venue?.Trim().Length ?? 0) is < 2 or > 120)
    {
        error = "Venue must be between 2 and 120 characters.";
        return false;
    }
    if (request.Status == "completed")
    {
        if (request.HomeScore is null or < 0 or > 99 || request.AwayScore is null or < 0 or > 99)
        {
            error = "Enter both final scores, between 0 and 99.";
            return false;
        }
    }
    else if (request.HomeScore is not null || request.AwayScore is not null)
    {
        error = "Scores can only be saved for completed matches.";
        return false;
    }

    using var command = connection.CreateCommand();
    command.CommandText = """
        SELECT COUNT(*) FROM teams
        WHERE game_id = $game AND team_id IN ($home, $away)
        """;
    command.Parameters.AddWithValue("$game", gameId);
    command.Parameters.AddWithValue("$home", request.HomeTeamId);
    command.Parameters.AddWithValue("$away", request.AwayTeamId);
    if (Convert.ToInt32(command.ExecuteScalar()) != 2)
    {
        error = "Both teams must belong to this tournament.";
        return false;
    }

    error = "";
    return true;
}

static string PairKey(int first, int second) =>
    first < second ? $"{first}:{second}" : $"{second}:{first}";
