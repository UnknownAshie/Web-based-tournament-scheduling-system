# Fieldhouse Tournament Manager

The scheduler is an ASP.NET Core 8 web app backed by SQLite. Tournament, organizer, team, player, and schedule records are stored in the database; standings are calculated by a SQLite view from completed match scores. The database starts empty, with no pending or completed demo matches.

## Run locally

From this directory, run:

```powershell
dotnet run --project .\server\TournamentScheduler.csproj
```

Open [http://localhost:5080](http://localhost:5080). On first run, create the administrator account in the setup screen. There are no default credentials. After setup, new users can create their own accounts from the login screen and manage tournaments in their own workspace.

All signed-in users can view every account's tournaments, schedules, teams, rosters, and standings. Tournament owners alone can edit or delete their records; account administration remains restricted to administrators. The page refreshes shared tournament data every 15 seconds while visible.

Administrators can open **Accounts** in the sidebar to edit account usernames, email addresses, and passwords, or delete accounts and their associated tournaments. The initial administrator account cannot be deleted while it is the only administrator.

The database is created at `server\data\tournament.db`. Set `TOURNAMENT_DB_PATH` before starting the server to use a different file. Existing file-based browser data is not imported into the database. The old browser scheduler's saved match list is cleared when present.

## ERD mapping

- `USERS`: username, email, role, and a salted PBKDF2 password hash. Existing `organizers` tables are migrated automatically.
- `games`: organizer-owned tournaments, sport, format, season, team limit, and location.
- `teams`: tournament teams and contact details.
- `players`: team rosters and jersey numbers.
- `schedule`: team fixtures, venue, date/time, status, and optional final scores.
- `standings` SQLite view: played/won/drawn/lost, goals, goal difference, and points derived from completed matches (3 points for a win, 1 for a draw).

All admin API routes require an authenticated organizer session. The app uses same-site HTTP-only cookies, anti-forgery tokens, and a login rate limit. It is configured for local use on `localhost`; do not expose it directly to the public internet without deployment hardening.
