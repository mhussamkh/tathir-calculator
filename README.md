# Stock purification calculator (حاسبة تطهير الأسهم)

A single-page calculator for purifying mixed Saudi (TASI) stocks. Log buys, sells, dividends and splits or bonus shares, enter the purification amounts published by Al-Osaimi (Maqasid), Al Rajhi Capital or Albilad Capital, and see what is due per stock and year.

Data is kept in the browser (localStorage). Use the backup tab to copy it out.

Run locally: `npm start`, then open http://localhost:3000.

## Accounts

Signing in with Google keeps each user's data in Postgres. The server needs two variables:

- `DATABASE_URL`: the Postgres connection string (on Railway, `${{Postgres.DATABASE_URL}}`)
- `GOOGLE_CLIENT_ID`: a Google OAuth "Web application" client ID whose authorized JavaScript origin is the site's URL

Without them the app still works and keeps data in the browser.
