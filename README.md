# HHMPZ / KeyWatch

Secret leak monitoring platform with an automated GitHub poller, organization dashboard, and admin console.

## Structure

- `keywatch-api/` — Go backend API, migrations, GitHub events/code-search poller, verifiers, and webhook alerter
- `hhmpz-web/` — Organization dashboard & public landing pages (React + Vite + TypeScript)
- `hhmpz-admin/` — Platform admin console (React + Vite + TypeScript)

## Local Setup

1. Copy `keywatch-api/.env.example` to `.env` and configure required values.
2. Start the backend:
   ```sh
   cd keywatch-api
   go run ./cmd/server
   ```
3. Start the frontends:
   ```sh
   cd hhmpz-web && npm install && npm run dev
   cd hhmpz-admin && npm install && npm run dev
   ```
