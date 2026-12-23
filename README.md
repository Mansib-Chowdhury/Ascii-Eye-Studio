# ASCII Eye Studio

ASCII Eye Studio needs a Node.js server for mandatory account access. The static-only GitHub Pages deployment is not suitable for storing accounts or protecting the admin roster.

## Run locally

Requirements: Node.js 22 or newer and persistent writable storage for the SQLite database.

```sh
npm install
export SESSION_SECRET="$(node -e 'console.log(require("node:crypto").randomBytes(48).toString("hex"))')"
export ADMIN_PASSWORD='set-a-unique-password-with-at-least-16-characters'
npm start
```

Open `http://localhost:3000`. New visitors must create an account or sign in before the converter is served. Phone numbers must include `+` and a country code. Phone numbers are used as login identifiers; SMS verification is not enabled. Passwords are hashed with bcrypt and are never returned by the admin API.

Visit `/admin` to sign in with `ADMIN_PASSWORD` and view the signup phone numbers and dates. The admin password is configured on the server and is not stored in the user database. Keep `SESSION_SECRET` private and stable across restarts. In production, serve the app only over HTTPS, set `NODE_ENV=production`, and configure a persistent volume for `DB_PATH`; do not use ephemeral serverless storage.

## Tests

```sh
npm test
```
