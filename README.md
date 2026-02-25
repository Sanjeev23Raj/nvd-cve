# NVD CVE Assessment Project
## Overview
This project integrates the NVD CVE API and stores the vulnerability data
in a relational database using pure SQL (SQLite).
It provides:
- CVE List page (/cves/list)
- Server-side Pagination
- Results Per Page (10, 50, 100)
- Server-side Sorting (Published Date / Last Modified Date)
- CVE Detail Page (/cves/{cve_id})
- SQL-based database (no ORM used)
---
## Tech Stack
- FastAPI
- SQLite
- Raw SQL
- Jinja2 Templates
- Requests
---
## Setup Instructions
### 1. Install dependencies
pip install -r requirements.txt
### 2. Run the application
uvicorn app.main:app --reload
### 3. Open in browser
http://127.0.0.1:8000/cves/list
---
## Database
Database file: `nvd.db`
Schema defined in: `schema.sql`

The database is created automatically on startup.