# Asokoro Estate Store Management System

Cloudflare-native construction inventory application for **WHITE DIAMOND PRIORITY DEVELOPMENT LTD**.

## Stack
React + TypeScript + Vite on Cloudflare Workers, with D1 (SQLite) as the database.

## Setup
1. Install Node.js 22+, then `npm install`.
2. Run `npx wrangler login`.
3. Run `npx wrangler d1 create asokoro-store-db` and insert the returned database ID into `wrangler.jsonc`.
4. Create `.dev.vars` based on `.dev.vars.example` and choose a long random bootstrap token.
5. Run `npm run db:local` then `npm run dev`.
6. Open the site and use Initial Administrator Setup to create the first account using that token.

## Cloudflare deployment
```bash
npx wrangler secret put BOOTSTRAP_TOKEN
npm run db:remote
npm run deploy
```
For future automatic deployment, connect the GitHub repository to Cloudflare Workers Builds. Migrate the remote D1 database first. In Cloudflare Workers Builds set build command to `npm run deploy` and the required D1 binding/ID in `wrangler.jsonc`. Cloudflare authentication and account selection are required.

## Roles and workflows
Administrator and manager can maintain buildings, suppliers and materials, approve requests, and receive stock. Storekeepers can receive stock and issue approved requests. Viewers can see records. Administrators create users. Receipts credit stock; approved requisitions may be issued once; SQL stock triggers prevent negative balances. Each transaction retains operator, timestamp and building where applicable. Reports export CSV (compatible with Excel).

## Production caution
This is an initial operational application, not a security-certified ERP. Test role policies, backups, ledger reconciliation, production account recovery and disaster recovery before use with critical records. Cloudflare D1 is SQLite-based, **not PostgreSQL**.
