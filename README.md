# Task service with authentication

Two Rust services implement the day 2 lab:

- `auth` on `127.0.0.1:8081` issues short-lived JWTs after a development login or
  a Google OAuth 2 authorization-code flow.
- `todo` on `127.0.0.1:8080` validates those JWTs and exposes user-owned tasks.

Both services run in memory. Restarting either service clears its state.

## Run locally

Rust 1.75 or newer is required. Copy the example configuration and replace the
JWT secret:

```bash
cp .env.example .env
sed -i 's/\r$//' .env
set -a
source .env
set +a
```

For an existing `.env`, do not copy the example again: run the `sed` command
above to remove Windows line endings without replacing your settings.

Start the task service:

```bash
cargo run --locked --bin todo
```

In another terminal, load the same environment and start the auth service:

```bash
cargo run --locked --bin auth
```

If startup reports that `PORT` or `AUTH_PORT` is invalid, check the exported
values in that terminal:

```bash
printf 'PORT=%q\nAUTH_PORT=%q\n' "$PORT" "$AUTH_PORT"
```

They must contain only a numeric port (0–65535), not a URL, whitespace, or
Windows carriage returns. If `source .env` reports `command not found`, run
`sed -i 's/\r$//' .env` to remove carriage returns. Fix `.env` if necessary,
then reload it in each terminal with `set -a; source .env; set +a`. The
defaults are `8080` for `PORT` and `8081` for `AUTH_PORT` when the variables
are unset.

## Step 1: validate a manually issued token

The task API rejects missing or invalid tokens with `401 Unauthorized`:

```bash
curl -i http://127.0.0.1:8080/tasks
```

## Step 2: development login

`ruben` receives `user` and `admin` roles. Other development users receive only
the `user` role.

```bash
TOKEN=$(curl -s 'http://127.0.0.1:8081/dev-login?as=ruben' |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')

curl -i http://127.0.0.1:8080/tasks \
  -H "Authorization: Bearer $TOKEN"
```

Create a task owned by the token subject:

```bash
curl -i -X POST http://127.0.0.1:8080/tasks \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Secure the API"}'
```

## Step 3: Google sign-in

1. Create an OAuth 2.0 web application in Google Cloud Console.
2. Register `http://127.0.0.1:8081/callback` as an authorized redirect URI.
3. Set all three Google variables in `.env`.
4. Set `DEV_LOGIN_ENABLED=false` for production-like testing.
5. Restart the auth service and open `http://127.0.0.1:8081/login`.

The callback verifies Google's `state`, exchanges the authorization code with
PKCE, obtains the verified Google profile, and returns the task-service JWT.

## Authorization model

The authorization model is RBAC:

- `user`: create tasks and read/update/delete only tasks whose `ownerId` equals
  the JWT `sub` claim.
- `admin`: read, update, or delete any task.

Access to another user's task returns `403 Forbidden`. Every JWT is checked for:

- HS256 signature;
- issuer (`iss`);
- audience (`aud`);
- expiration (`exp`);
- issued-at time (`iat`);
- required subject and roles.

HS256 is suitable for this local lab. In production, prefer asymmetric signing
so the task service only receives a public verification key.

## API documentation

- Swagger UI: `http://127.0.0.1:8080/docs/`
- OpenAPI: `http://127.0.0.1:8080/openapi.json`

Swagger's task operations contain an **Authorize** button. Paste a JWT returned
by the auth service.
