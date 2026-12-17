# Threat Intelligence Aggregator

A containerized REST API that automatically collects, normalizes, and serves threat intelligence from multiple open-source feeds.

Built with Python, Flask, SQLAlchemy, and APScheduler, the application aggregates indicators of compromise (IOCs) from CISA KEV, AbuseIPDB, and URLhaus into a unified, searchable database with JWT-authenticated access.

The application is distributed as a Docker image through Docker Hub, allowing users to deploy it without building the application from source.

## Features

- **Multi-source threat aggregation** — Collects threat intelligence from CISA Known Exploited Vulnerabilities (KEV), AbuseIPDB, and URLhaus.
- **Normalized data model** — Converts different feed formats into a unified `Threat` schema with consistent fields for severity, confidence, and indicators.
- **JWT authentication** — Provides user registration and login with password hashing and token-based authentication.
- **Advanced search and filtering** — Supports filtering by source, severity, threat type, date range, and text search.
- **Bookmark system** — Allows authenticated users to bookmark threats and attach analyst notes.
- **Statistics endpoint** — Provides aggregated threat statistics and daily trend information.
- **Scheduled background synchronization** — Uses APScheduler to periodically retrieve and update threat intelligence without blocking API requests.
- **Containerized deployment** — Runs the API and scheduler as separate Docker containers.
- **Persistent storage** — Uses a shared Docker volume to preserve the SQLite database across container restarts and upgrades.
- **Configurable environment** — Supports environment-based application secrets, API credentials, and synchronization intervals.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python 3.12 |
| API framework | Flask |
| ORM | Flask-SQLAlchemy |
| Authentication | Flask-JWT-Extended |
| Password hashing | bcrypt |
| Background scheduling | APScheduler |
| Database | SQLite |
| Application server | Gunicorn |
| Containerization | Docker |
| Container orchestration | Docker Compose |
| Image registry | Docker Hub |

## Threat Intelligence Sources

| Source | Data collected | Synchronization interval |
|---|---|---|
| CISA KEV | Known exploited vulnerabilities | 24 hours |
| AbuseIPDB | Malicious IP addresses | 12 hours |
| URLhaus | Malware-associated URLs | 1 hour |

Synchronization intervals are configurable through environment variables.

**Note:** VirusTotal and AlienVault OTX are not currently implemented.

## Architecture

The application consists of two containers using the same Docker image but running different processes.

| Container | Responsibility |
|---|---|
| `threat-intel-api` | Runs the Flask application and exposes the REST API on port 5000. |
| `threat-intel-scheduler` | Runs APScheduler and periodically executes feed synchronization jobs. |

Both containers mount the same persistent Docker volume at `/data`, allowing the API and scheduler to access the same SQLite database.

```text
                 User / API Client
                        |
                        |
                  HTTP Requests
                        |
                        v
              +-------------------+
              |   Flask API       |
              |   Port 5000       |
              +-------------------+
                        |
                        v
              +-------------------+
              |  SQLite Database |
              |  /data            |
              +-------------------+
                        ^
                        |
              +-------------------+
              |  APScheduler      |
              |  Background Jobs  |
              +-------------------+
                        |
             +----------+----------+
             |          |          |
             v          v          v
           CISA      AbuseIPDB   URLhaus
```

## Docker Deployment

### Prerequisites

- Docker Engine
- Docker Compose v2 or later
- AbuseIPDB API key
- URLhaus authentication key

### 1. Create a deployment directory

```bash
mkdir threat-intel-deployment
cd threat-intel-deployment
```

### 2. Create `compose.yaml`

Create a file named `compose.yaml` with the following configuration:

```yaml
services:
  api:
    image: corille/threat-intel-aggregate:0.1.0
    container_name: threat-intel-api
    restart: unless-stopped
    env_file:
      - .env
    environment:
      DATABASE_URL: sqlite:////data/threat_intel.db
    ports:
      - "5000:5000"
    volumes:
      - threat-intel-data:/data

  scheduler:
    image: corille/threat-intel-aggregate:0.1.0
    container_name: threat-intel-scheduler
    restart: unless-stopped
    env_file:
      - .env
    environment:
      DATABASE_URL: sqlite:////data/threat_intel.db
    command: ["python", "-m", "services.scheduler"]
    volumes:
      - threat-intel-data:/data

volumes:
  threat-intel-data:
```

### 3. Configure environment variables

Create a `.env` file in the same directory:

```env
# Application security
SECRET_KEY=REPLACE_WITH_RANDOM_SECRET
JWT_SECRET_KEY=REPLACE_WITH_ANOTHER_RANDOM_SECRET

# Threat intelligence API credentials
ABUSEIPDB_API_KEY=YOUR_ABUSEIPDB_API_KEY
URLHAUS_AUTH_KEY=YOUR_URLHAUS_AUTH_KEY

# Feed synchronization intervals (hours)
CISA_SYNC_HOURS=24
ABUSEIPDB_SYNC_HOURS=12
URLHAUS_SYNC_HOURS=1
```

Generate independent application secrets:

```bash
openssl rand -hex 32
openssl rand -hex 32
```

Replace the two placeholder secret values with the generated values.

Protect the environment file:

```bash
chmod 600 .env
```

**Important:** Never commit `.env` to Git or share application secrets and API credentials publicly.

### 4. Start the application

Validate the Compose configuration:

```bash
docker compose config --quiet
```

Pull the published image:

```bash
docker compose pull
```

Start both containers:

```bash
docker compose up -d
```

### 5. Verify deployment

Check container status:

```bash
docker compose ps
```

Check API health:

```bash
curl http://localhost:5000/health
```

Expected response:

```json
{
  "status": "healthy"
}
```

Check scheduler logs:

```bash
docker compose logs scheduler
```

The scheduler should report its configured synchronization intervals and successful startup.

**Note:** Scheduled feed synchronization runs according to the configured intervals. Starting the scheduler does not immediately trigger every feed.

## API Reference

Base URL:

```text
http://localhost:5000
```

### Authentication

Registration and login do not require an existing JWT.

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/auth/register` | Create a user account |
| POST | `/api/auth/login` | Authenticate and receive a JWT |
| GET | `/api/auth/me` | Retrieve the authenticated user's information |

### Authentication Header

Protected endpoints require a valid access token:

```http
Authorization: Bearer <access_token>
```

### Threats

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/threats/` | Retrieve paginated threats |
| GET | `/api/threats/<id>` | Retrieve an individual threat |
| GET | `/api/threats/stats` | Retrieve aggregated threat statistics |
| POST | `/api/threats/search` | Perform advanced threat searches |
| GET | `/api/threats/bookmarks` | Retrieve the user's bookmarked threats |
| POST | `/api/threats/<id>/bookmark` | Bookmark a threat |
| PUT | `/api/threats/<id>/bookmark` | Update bookmark notes |
| DELETE | `/api/threats/<id>/bookmark` | Remove a bookmark |

### Threat Query Parameters

The `GET /api/threats/` endpoint supports filtering through query parameters.

| Parameter | Description | Example |
|---|---|---|
| `source` | Filter by intelligence source | `CISA` |
| `severity` | Filter by severity | `critical` |
| `type` | Filter by threat type | `vulnerability` |
| `search` | Search threat text and identifiers | `CVE-2024` |
| `days` | Limit results to the last N days | `7` |
| `page` | Pagination page | `1` |
| `per_page` | Results per page | `20` |

Example:

```bash
curl "http://localhost:5000/api/threats/?severity=critical&days=30" \
  -H "Authorization: Bearer <access_token>"
```

### Feed Management

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/feeds/sources` | Retrieve configured feed sources |
| POST | `/api/feeds/fetch/cisa` | Manually trigger CISA synchronization |
| POST | `/api/feeds/fetch/abuseipdb` | Manually trigger AbuseIPDB synchronization |
| POST | `/api/feeds/fetch/urlhaus` | Manually trigger URLhaus synchronization |

Feed synchronization endpoints require authentication.

## Example API Workflow

### 1. Register an account

```bash
curl -X POST http://localhost:5000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"analyst@example.com","password":"YOUR_PASSWORD"}'
```

### 2. Log in

```bash
curl -X POST http://localhost:5000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"analyst@example.com","password":"YOUR_PASSWORD"}'
```

Save the returned access token for subsequent requests.

### 3. Retrieve threat statistics

```bash
curl http://localhost:5000/api/threats/stats \
  -H "Authorization: Bearer <access_token>"
```

### 4. Retrieve threats

```bash
curl http://localhost:5000/api/threats/ \
  -H "Authorization: Bearer <access_token>"
```

### 5. Trigger a feed synchronization

```bash
curl -X POST http://localhost:5000/api/feeds/fetch/cisa \
  -H "Authorization: Bearer <access_token>"
```

## Data Model

The application normalizes feed data into a unified `Threat` model.

```text
Threat
├── threat_id
├── source
├── threat_type
├── title
├── description
├── severity
├── confidence_score
├── indicators
├── threat_metadata
└── date_discovered
```

| Field | Description |
|---|---|
| `threat_id` | Source-native identifier, such as a CVE or IP address |
| `source` | Originating feed: CISA, AbuseIPDB, or URLhaus |
| `threat_type` | Classification such as vulnerability, malicious IP, or malware URL |
| `title` | Short threat description |
| `description` | Additional threat information |
| `severity` | Normalized severity classification |
| `confidence_score` | Confidence value where applicable |
| `indicators` | JSON data containing source-specific indicators |
| `threat_metadata` | JSON data containing additional source context |
| `date_discovered` | Date the threat was discovered or recorded |

The application also maintains user and bookmark records to support authentication and analyst workflows.

## Configuration Reference

| Variable | Description | Default |
|---|---|---|
| `SECRET_KEY` | Flask application signing secret | Application fallback |
| `JWT_SECRET_KEY` | JWT signing secret | Application fallback |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API credential | None |
| `URLHAUS_AUTH_KEY` | URLhaus authentication credential | None |
| `CISA_SYNC_HOURS` | CISA synchronization interval | `24` |
| `ABUSEIPDB_SYNC_HOURS` | AbuseIPDB synchronization interval | `12` |
| `URLHAUS_SYNC_HOURS` | URLhaus synchronization interval | `1` |
| `DATABASE_URL` | Database connection string | SQLite database |

The Docker Compose deployment explicitly sets `DATABASE_URL` to:

```text
sqlite:////data/threat_intel.db
```

This ensures that both containers use the shared persistent database.

## Container Management

View running containers:

```bash
docker compose ps
```

View API logs:

```bash
docker compose logs -f api
```

View scheduler logs:

```bash
docker compose logs -f scheduler
```

Restart the application:

```bash
docker compose restart
```

Stop the application:

```bash
docker compose down
```

Update to a newer published image version:

1. Update the image tag in `compose.yaml`.
2. Pull the new image.
3. Recreate the containers.

```bash
docker compose pull
docker compose up -d
```

**Database persistence:** Running `docker compose down` preserves the named database volume. Avoid `docker compose down -v` unless you intentionally want to delete the persistent database.

## Development and Source Code

The source code is available on GitHub:

[Threat_Intel_Aggregate](https://github.com/ConnorOrille/Threat_Intel_Aggregate)

The published Docker image is available on Docker Hub:

[corille/threat-intel-aggregate](https://hub.docker.com/r/corille/threat-intel-aggregate)

Published image:

```text
corille/threat-intel-aggregate:0.1.0
```

The Docker image allows users to deploy the application without cloning the repository or building the image locally.

For source-code development, clone the repository and work with the Python backend and Docker build configuration.

## Future Development

Potential future improvements include:

- React-based web dashboard for users who do not want to interact with the REST API directly.
- Additional threat intelligence integrations, including VirusTotal and AlienVault OTX.
- Improved analyst workflows and threat investigation tools.
- PostgreSQL deployment configuration for larger installations.
- Enhanced monitoring, logging, and database backup procedures.

## License

See the repository for licensing information.
