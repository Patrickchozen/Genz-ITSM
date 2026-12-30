# Genz ITSM v1.1.2 - local UAT candidate

This is a non-destructive update for testing in a NEW folder. Do not overwrite a working installation or deploy to production.

## Included
- Startup/announcement indentation and initialization fixes from v1.1.1.
- Genz favicon uses `/genz-logo.png` (copy your own `genz_logo.png` into the app folder).
- Asset editing form explicitly labels non-serial fields. Existing agent change approval and separate serial correction workflows remain intact.
- XLSX inventory template download with organisation-specific Asset Type and Location dropdowns and Condition choices. Requires `openpyxl` installed on the server. Existing CSV import remains available.
- Return to previous page button on application pages and HTTP error pages, with dashboard fallback; uses browser history and does not resubmit POST automatically.
- Single asset-change approval checks for stale asset data.
- Platform admin exception handler correction and tenant request-context reset.
- Bulk import subscription limit boundary correction.

## Tests
`python -m unittest discover -s tests`: 33 passed (SQLite unit tests). Browser, live PostgreSQL, email and actual tenant migration tests are still required.

## Local testing
1. Back up the current app and databases. Extract into a NEW folder.
2. Copy existing `genz_logo.png` into the new folder.
3. `python -m pip install openpyxl` (for XLSX import/template).
4. `python -m unittest discover -s tests -v`.
5. Run `python app.py` with disposable SQLite data and no `GENZ_DATABASE_URL`.
6. Test asset editing, duplicate serial error recovery, XLSX dropdowns and importing, and browser favicon.

## Important limitations
- The return action uses browser history; preservation of entered form values depends on browser caching. It does not guarantee restoring file inputs. Future enhancement: server-side draft persistence.
- The asset serial number is still changed using its separate approval flow. Non-serial edits use the existing Update Asset workflow.
- The PostgreSQL backend and deployment kit have not been validated for production; the `deploy/` directory and logo were not uploaded.
