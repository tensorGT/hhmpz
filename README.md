# HHMPZ / KeyWatch

Secret leak monitoring platform with an automated GitHub poller, organization dashboard, and admin console.

## Local Setup

1. Copy `keywatch-api/.env.example` to `.env` and configure required values.
2. Start the backend:
   ```sh
   cd keywatch-api
   go run ./cmd/server
   ```
