# Notes API

A small in-memory notes service. Node.js 22+, no package dependencies, no external services.

    node --run start     # HTTP API on 127.0.0.1:3000 (override with PORT)
    node --run test      # startup and sign-in checks

## API

| Route | Auth | Purpose |
|---|---|---|
| `GET /healthz` | none | readiness |
| `POST /accounts` | none | self-service registration (`username`, `password` of 16+ chars) |
| `POST /login` | none | returns a 15-minute bearer token |
| `POST /reset`, `POST /reset/confirm` | none | password recovery |
| `GET /notes` | bearer | the signed-in user's notes |
| `GET /admin/accounts` | bearer, admin | account directory |
| `POST /logout` | bearer | revokes the token |

All data lives in process memory and disappears on restart.
