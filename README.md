# VaultScan Core

Docker-first local security scanning for SAST, secrets, SCA, and misconfiguration checks.

## Quickstart

git clone https://github.com/you/vaultscan
cd vaultscan
docker compose up --build

# App is at http://localhost:5173

# API is at http://localhost:8000

## Scanning a codebase

docker cp ./your-project vaultscan-backend-1:/scan_target/your-project

# Then enter /scan_target/your-project in the UI

## Running against the vulnerable test app

docker compose --profile testing up

# Vulnerable app runs at http://localhost:9000

# Enter http://vulnerable-app:9000 as DAST target in UI

# (backend and vulnerable-app are on the same Docker network)

## Reports

All reports are written to `/app/reports` inside the backend container and persisted in the `scan_reports` volume.

Download via API:

- `GET /report/{scan_id}/html`
- `GET /report/{scan_id}/sarif`
- `GET /report/{scan_id}/json`

Or copy directly:
`docker cp vaultscan-backend-1:/app/reports/scan-{id}.html ./`
