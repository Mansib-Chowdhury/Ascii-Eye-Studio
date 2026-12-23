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

Visit `/admin` to sign in with `ADMIN_PASSWORD` and view the signup phone numbers and dates. Locally, accounts are stored in `data/accounts.json`, outside the served pages and ignored by Git. On Vercel, the app stores one private JSON record per account in a private Vercel Blob store; filenames contain only a phone-number hash. The admin page and API expose only phone numbers and signup dates. Never add account data or passwords to the GitHub repository—even a private repo retains them in Git history.

## Deploy to Vercel

Import this repository into Vercel, create a **private** Blob store, and connect it to the project. Set `SESSION_SECRET` to at least 32 random bytes and `ADMIN_PASSWORD` to a unique password of at least 16 characters in the Vercel project environment variables, then deploy. Vercel supplies private Blob access to the linked app. Use the resulting site's `/admin` route for the roster. GitHub Pages cannot run the required Node API.

For local development, set `SESSION_SECRET` and `ADMIN_PASSWORD` as shown above; the app creates the JSON file automatically. Keep `SESSION_SECRET` private and stable across restarts. Use persistent storage if running the local JSON-file mode in production.

## Tests

```sh
npm test
```
