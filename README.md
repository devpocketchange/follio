# Follio

A mobile-first personal finance tracker. Runs on a home server, accessible from anywhere via Tailscale as a PWA on iPhone.

---

## Stack

- **Backend**: Node.js + Express
- **Database**: SQLite (better-sqlite3)
- **Frontend**: Vanilla JS, single-file PWA
- **Bank sync**: Plaid API (sandbox / production)

---

## Setup

### 1. Install dependencies

```bash
npm install
```

### 2. Configure environment

Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

```env
PLAID_CLIENT_ID=your_client_id
PLAID_SECRET=your_secret
PLAID_ENV=sandbox           # or production
APP_SECRET=your-random-secret
PLAID_TOKEN_ENC_KEY=your-32-byte-key   # optional, falls back to APP_SECRET
PORT=3001                   # optional, default 3001
```

### 3. Start the server

```bash
npm start
```

The server binds to `0.0.0.0:3001` — accessible on all interfaces including Tailscale.

### 4. Access from iPhone

1. Make sure Tailscale is running on both your server and iPhone
2. Get your machine's Tailscale IP:
   ```bash
   tailscale ip -4
   ```
3. Open Safari and go to `http://<tailscale-ip>:3001`

### 5. Add to Home Screen (PWA)

In Safari: Share → "Add to Home Screen" — runs like a native app with no browser chrome.

---

## Features

- Track income & expenses manually
- Connect bank accounts via Plaid (automatic transaction sync)
- Recurring transactions (weekly / monthly / yearly)
- Category breakdown with visual bars
- 6-month trend chart
- Browse by month
- SQLite storage (`data/finances.db`)

---

## Data

All data lives in `data/finances.db`. Back it up by copying that file.

---

## Deploying with pm2

```bash
pm2 start server.js --name follio
pm2 save
pm2 startup
```

---

## Plaid Sandbox Testing

In sandbox mode, use these credentials when connecting a bank:

| Field    | Value       |
|----------|-------------|
| Username | `user_good` |
| Password | `pass_good` |
| MFA code | `1234`      |
