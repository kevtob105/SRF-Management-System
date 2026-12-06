# Performance Optimization v1.28

## Scope

This release reduces repeated network transfer and Google Apps Script work without changing SRF record fields, parser behavior, spreadsheet schema, or ADMIN/REPORTER authorization rules.

## Main change: version-based synchronization

Previously, the workspace downloaded the complete SRF dataset every 30 seconds for background synchronization. With a large dataset this repeatedly transferred and parsed all records even when nobody had changed anything.

The backend now exposes an authenticated `version` action. It returns a small opaque version token. Successful mutations already pass through `clearRecordsCache()`; that function now also advances the dataset version.

The frontend now:
- stores the last synchronized version in browser localStorage;
- checks the small version token every 30 seconds;
- downloads the full dataset only when the version changes or no local version is known;
- continues to show the local record cache immediately while checking the server in the background.

## Compatibility and security

- The `version` action requires the same valid server session as other data actions.
- Users who must change their temporary PIN cannot call it.
- The `get` action still returns the same records array, with an additional `version` property.
- Existing record data and spreadsheet columns are unchanged.
- Existing clients that do not call `version` continue to use the `get` action normally.
- No PIN, token, or personal authentication material is stored in the version token.

## Deployment

1. Update the Apps Script project with the revised `backend/Code.gs`.
2. Deploy the existing Web App deployment as a **New version**, preserving its URL and access settings.
3. Merge/publish the frontend changes from this branch to GitHub Pages.
4. Hard-refresh the browser with Ctrl+F5, then sign in normally.

## Validation checklist

1. Sign in and confirm the workspace loads cached data or performs the initial full fetch.
2. Open browser Developer Tools → Network. Wait for one background sync interval (30 seconds).
3. When no one changes data, confirm the request is the small `version` action and no full `get` action follows.
4. Create or update one test SRF. Confirm another signed-in browser detects the changed version and performs a full refresh within the next polling interval.
5. Confirm ADMIN and REPORTER permissions remain unchanged.
6. Confirm a hard refresh and a new login still load the same records.

## Expected effect

For idle sessions, periodic traffic changes from a full records response to a small version response. Full dataset transfer is retained for initial load and after actual database mutations.
