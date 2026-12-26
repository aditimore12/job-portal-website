# TalentBridge — Job Portal Website

A candidate and recruiter marketplace with job discovery and an applicant pipeline.

## Product scope

The next right opportunity starts here.

This is a separate full-stack Node.js application with a responsive browser interface, authenticated JSON API, role-aware access checks, SQLite persistence, audit events, CSV export, and curated demo data.

## Technology

- Node.js native HTTP server and `node:sqlite` (no third-party runtime packages required)
- SQLite tables per resource, indexed timestamps, user/session tables and audit log
- Scrypt password hashing, random server-side sessions, HTTP-only cookies, role checks, basic login rate limiting, CSP/security headers
- Responsive HTML/CSS/JavaScript frontend with accessible forms, tables, status badges, filters and mobile navigation

## Requirements

- Node.js **22.13 or newer** (the built-in `node:sqlite` module is required)
- npm (bundled with Node.js)

## Run locally in IntelliJ IDEA

1. Extract this project folder.
2. In IntelliJ IDEA, choose **File → Open** and select the extracted `job-portal-website` folder.
3. Open the built-in Terminal and run:

   ```powershell
   node --version
   npm install
   npm start
   ```

   There are no external npm dependencies; `npm install` simply prepares the local npm project.
4. Open **http://localhost:3000** in your browser.
5. Sign in using one of the demo accounts below. All demo accounts use password `Demo@1234`.

## Demo accounts

| Role | Email | Password |
|---|---|---|
| Candidate | `candidate@talentbridge.demo` | `Demo@1234` |
| Recruiter | `recruiter@talentbridge.demo` | `Demo@1234` |
| Admin | `admin@talentbridge.demo` | `Demo@1234` |

## Core modules

- **Job listings** — Role-aware record management with validation and audit history.
- **Companies** — Role-aware record management with validation and audit history.
- **Applications** — Role-aware record management with validation and audit history.
- **Interviews** — Role-aware record management with validation and audit history.
- **Saved jobs** — Role-aware record management with validation and audit history.

## API overview

- `GET /api/config` — public application configuration
- `POST /api/login`, `POST /api/logout`, `GET /api/session` — session authentication
- `GET /api/overview` — role-filtered overview metrics and recent activity
- `GET /api/records/:resource` — filtered/paginated resource listing
- `POST /api/records/:resource` — validated record creation
- `PATCH /api/records/:resource/:id` — role-checked updates
- `DELETE /api/records/:resource/:id` — restricted deletion
- `GET /api/export/:resource.csv` — role-filtered CSV export
- `GET /api/audit` — administrator-only audit view

## Database and demo data

The first run creates `data/app.sqlite` and seeds demo users and records. The database is persistent across restarts. To reset the local demo completely, stop the server and delete `data/app.sqlite`, `data/app.sqlite-shm`, and `data/app.sqlite-wal`; restarting recreates the sample dataset. Never delete a live or production database to reset application state.

## Verification

Run these commands in the project terminal:

```powershell
npm run check
npm test
```

The tests start an isolated server with a temporary SQLite database and verify authentication, overview access, a permitted create operation, and unauthenticated denial.

## Important deployment notes

- This is a local evaluation build, not a hardened public production service. Replace demo identities, configure account provisioning, HTTPS, backups, monitoring, database migrations, and a production-grade deployment environment before real use.
- Review and extend the row-level access policies for the exact business rules of the organisation.
- Uploaded files are represented as demo metadata/links; add a private object-storage service before accepting sensitive documents.
- Do not commit `data/app.sqlite`, secrets, production data, or private documents.
- Configure `PORT` and `DB_PATH` through environment variables when running separate instances.

## Access model
- `candidate`: public published jobs, own applications, saved roles and interview details.
- `employer`: company/job management and candidate pipeline for owned listings.
- `admin`: moderation and workspace oversight.
- Candidate resumes should be stored in a private object bucket before production; the demo records filenames/links only.

