# SRF Management System — Server Authentication v1.27

This branch contains a staged server-authentication migration. **Do not publish the new frontend to GitHub Pages until the Apps Script backend has been replaced and initialized.**

## What changes

- Login PINs are verified by Google Apps Script, not by JavaScript in the browser.
- PIN hashes and per-account salts are stored in Apps Script Script Properties.
- Successful login returns a random server session token. Only a SHA-256 hash of that token is stored server-side.
- Sessions expire after 12 hours and are checked on every protected API request.
- Five failed login attempts per account trigger a 15-minute lockout.
- First login requires the user to replace their temporary PIN with a 6–32 character PIN.
- All authenticated users can read the shared SRF records, matching the team's current shared-visibility policy.
- Reporter accounts can create, update, and delete only records whose reporter ownership is their own account.
- TIM INPUT - ISAN, TIM INPUT - RONALDO, TIM INPUT - RAHMA, and KEVIN are server-side ADMIN accounts. They can perform cross-reporter changes, merge/continue linked records, and archive or clear the database.
- The API rejects unauthenticated GET requests. All frontend data access uses authenticated POST actions.

## Account roles

| Account | Server role |
| --- | --- |
| TIM INPUT - ISAN | ADMIN |
| TIM INPUT - RONALDO | ADMIN |
| TIM INPUT - RAHMA | ADMIN |
| KEVIN | ADMIN |
| DAVID | REPORTER |
| ALDI | REPORTER |
| AFIF | REPORTER |
| ALFIN | REPORTER |
| MAZLAN | REPORTER |
| STEVEN | REPORTER |

The role map is defined in backend/Code.gs in SRF_ACCOUNTS. Change it only when the team's access policy changes.

## Deployment order

### 1. Back up the current Apps Script project

Open the Google Apps Script project currently used by SRF Management System. Make a copy of the existing Code.gs source before replacing it. Do not create a new Apps Script project unless you intentionally want a new Web App URL.

### 2. Replace Code.gs

Copy the complete contents of backend/Code.gs on branch server-auth-v1.27.

Paste it into the existing Apps Script project's Code.gs, replace the old contents, then Save.

### 3. Initialize server-side credentials once

In the Apps Script editor:

1. Select function initializeSrfSecurity.
2. Click Run and approve the required Google permissions.
3. Open the execution log.
4. Copy each account's temporary PIN and distribute it privately to that account owner.

**Important:** Run initializeSrfSecurity() once only. It refuses to initialize a second time. The function creates a distinct temporary PIN for each account and forces a PIN change on first login. Do not share the execution log or send one person's PIN to another person.

To reset one user's PIN later, run resetSrfAccountPin('ACCOUNT NAME') from the Apps Script editor and privately distribute the new temporary PIN. The next login forces a PIN change.

To inspect account setup without revealing PINs, run getSrfSecurityStatus().

### 4. Update the existing Web App deployment

In Apps Script:

1. Open Deploy → Manage deployments.
2. Edit the existing Web App deployment (pencil icon).
3. Select New version.
4. Keep the existing deployment's access setting. The frontend calls the API without a Google sign-in cookie; if the deployment currently uses anonymous access, keep Anyone and rely on the server-issued token for data access.
5. Click Deploy.

Editing the existing deployment is preferred so the Web App URL stays the same. If you create a new deployment with a different URL, update SCRIPT_URL in docs/index.html before publishing the frontend.

The web app should execute as the script owner so it can read/write the connected Google Sheet.

### 5. Validate the backend before publishing the frontend

Run getSrfSecurityStatus() in Apps Script and confirm:

- initialized is true.
- All ten accounts have pinConfigured: true.
- All ten accounts have mustChangePin: true before first login (until each user changes their PIN).

The unauthenticated public GET endpoint should return AUTH_REQUIRED, not SRF data.

### 6. Publish the matching frontend

After the backend is live and initialized, publish docs/index.html from this branch to the repository's GitHub Pages branch/folder. The frontend is version v1.27 and uses the existing Apps Script URL.

If the frontend is published before the backend update, login and cloud access will fail. Keep the current live frontend until step 5 is complete.

## First-login process for the team

Each person selects their account, enters the temporary PIN assigned privately, and is required to set a new PIN (6–32 characters). After this, the workspace opens. Later logins use the new PIN.

The token is stored in sessionStorage, not localStorage. Reloading a tab can restore the session while the tab remains open; a new browser session requires login again.

## Important permission behavior

- Reporter ownership is checked against the existing record on the server, not the browser.
- Reporters cannot change a record's reporter owner, merge into a different reporter's record, or delete another reporter's record.
- Cross-reporter Merge / Lanjutan, database clearing, and archive operations are limited to ADMIN.
- This release does not yet implement a server-backed approval-request workflow for cross-reporter operations. Client-only approval prompts are deliberately removed; use TIM INPUT or KEVIN for those cases.

## Validation performed in this branch

- backend/Code.gs passes JavaScript syntax validation.
- docs/index.html inline JavaScript blocks pass syntax validation.
- The frontend contains no PIN map, default PINs, or client-side approval-request store.
- Direct Apps Script deployment, real Google Sheets requests, first-login PIN rotation, and role-denial tests must still be performed in the Apps Script / browser environment.
