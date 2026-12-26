# Local development stack

Postgres 16, Ory Hydra v2.2 and a dev-mode Vault for running the backend locally.
None of this is for production, and nothing here deploys: production changes
only through a merge or push that the Jenkins pipeline builds.

```sh
make dev         # start Postgres (127.0.0.1:55433), Hydra (4444/4445) and Vault (8200), then run the backend on :7468
make dev-down    # stop the stack (data kept in the pgdata volume)
```

`make dev-up` and `make run` do the two halves separately. Migrations run when
the backend starts.

- **CIAM UI:** in `Authsec-ui`, set `VITE_API_URL=http://localhost:7468` and run `npm run dev` (port 3000, which `WEBAUTHN_ORIGIN` and `CORS_ALLOW_ORIGIN` in `dev.env` name).
- **IGA console:** in `authsec-iga-console`, set `AUTHSEC_API_URL=http://localhost:7468` in `.env.local` and run `npm run dev` (port 4320; its dev server forwards API calls, so no CORS entry is needed).
- **Email:** without SMTP, OTPs are printed in the backend log. This only happens because `ENVIRONMENT=development`.
- **Tests:** `make` lists the test commands. They use any Postgres on `127.0.0.1:5432` (Postgres.app, Homebrew), else this stack's, and make their own databases. The pipeline runs the same suites before every deploy.
