# ASCII Eye Studio

ASCII Eye Studio needs a Node.js server for mandatory account access. The static-only GitHub Pages deployment is not suitable for storing accounts or protecting the admin roster.

## Run locally

Requirements: Node.js 22 or newer and writable persistent storage for one JSON account file.

```sh
npm install
export SESSION_SECRET="$(node -e 'console.log(require("node:crypto").randomBytes(48).toString("hex"))')"
export ADMIN_PASSWORD='set-a-unique-password-with-at-least-16-characters'
npm start
```

Open `http://localhost:3000`. New visitors must create an account or sign in before the converter is served. Phone numbers must include `+` and a country code. Phone numbers are used as login identifiers; SMS verification is not enabled. Passwords are hashed with bcrypt and are never returned by the admin API.

Visit `/admin` to sign in with `ADMIN_PASSWORD` and view the signup phone numbers and dates. Accounts are kept in `data/accounts.json` by default, outside the served pages and ignored by Git; set `ACCOUNT_FILE` to a persistent path when deploying. The JSON file includes password hashes for login, but the admin page and API only expose phone numbers and signup dates. Never add the account file or passwords to the GitHub repository—even a private repo retains them in Git history. Keep `SESSION_SECRET` private and stable across restarts. Run one Node server instance with persistent storage; in production, serve it only over HTTPS, set `NODE_ENV=production`, and remember GitHub Pages cannot run the required Node API.

## Tests

```sh
npm test
```
