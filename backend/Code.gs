const SHEET_NAME = 'SRF_Records';
const ARCHIVE_PREFIX = 'Archive_';
const CACHE_KEY = 'SRF_RECORDS_CACHE_V3';
const CACHE_TTL_SEC = 45;
const DATA_VERSION_KEY = 'SRF_DATA_VERSION_V1';

// Authentication configuration. Roles are enforced here, never from client-supplied fields.
const SRF_ACCOUNTS = {
  'TIM INPUT - ISAN': 'ADMIN',
  'TIM INPUT - RONALDO': 'ADMIN',
  'TIM INPUT - RAHMA': 'ADMIN',
  'KEVIN': 'ADMIN',
  'DAVID': 'REPORTER',
  'ALDI': 'REPORTER',
  'AFIF': 'REPORTER',
  'ALFIN': 'REPORTER',
  'MAZLAN': 'REPORTER',
  'STEVEN': 'REPORTER'
};

const AUTH_PREFIX = 'SRF_AUTH_';
const SESSION_PREFIX = 'SRF_SESSION_';
const AUTH_READY_KEY = 'SRF_AUTH_V1_INITIALIZED';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const PIN_MIN_LENGTH = 6;
const PIN_MAX_LENGTH = 32;
const PIN_HASH_ROUNDS = 2000;
const PIN_HASH_ROUNDS_LEGACY = 12000;
const LOGIN_FAIL_LIMIT = 5;
const LOGIN_FAIL_TTL_SEC = 15 * 60;

/**
 * RUN ONCE from the Apps Script editor after replacing the old Code.gs.
 * Creates a different 8-digit temporary PIN for each account and logs the
 * one-time list. Every account must change that PIN at its first login.
 */
function initializeSrfSecurity() {
  const props = PropertiesService.getScriptProperties();
  if (props.getProperty(AUTH_READY_KEY) === 'true') {
    throw new Error('SRF authentication is already initialized. Use resetSrfAccountPin(username) to reset one account.');
  }

  const tempPins = [];
  Object.keys(SRF_ACCOUNTS).forEach(function(username) {
    const tempPin = generateTemporaryPin_();
    setAccountPin_(username, tempPin, true);
    tempPins.push({ username: username, role: SRF_ACCOUNTS[username], temporaryPin: tempPin });
  });

  props.setProperty(AUTH_READY_KEY, 'true');
  Logger.log('SRF SECURITY INITIALIZED. Distribute each temporary PIN privately; users must change it at first login.');
  Logger.log(JSON.stringify(tempPins, null, 2));
  return { status: 'ok', initialized: true, accounts: tempPins.length };
}

/**
 * Developer/admin maintenance helper. Run manually in Apps Script editor.
 * Resets one account to a new one-time PIN and forces a PIN change at next login.
 */
function resetSrfAccountPin(username) {
  const clean = normalizeUsername_(username);
  if (!SRF_ACCOUNTS[clean]) throw new Error('Unknown SRF account: ' + clean);
  const tempPin = generateTemporaryPin_();
  setAccountPin_(clean, tempPin, true);
  Logger.log('Temporary PIN for ' + clean + ': ' + tempPin);
  return { username: clean, role: SRF_ACCOUNTS[clean], temporaryPin: tempPin };
}

/**
 * Diagnostic helper: returns usernames/roles and whether a first-login PIN change is pending.
 * It never returns password hashes, salts, or session tokens.
 */
function getSrfSecurityStatus() {
  const props = PropertiesService.getScriptProperties();
  const accounts = Object.keys(SRF_ACCOUNTS).map(function(username) {
    return {
      username: username,
      role: SRF_ACCOUNTS[username],
      mustChangePin: props.getProperty(accountPropKey_(username, 'FORCE_CHANGE')) === 'true',
      pinConfigured: !!props.getProperty(accountPropKey_(username, 'HASH'))
    };
  });
  return { initialized: props.getProperty(AUTH_READY_KEY) === 'true', accounts: accounts };
}

function getSheet(sheetName) {
  const targetName = sheetName || SHEET_NAME;
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  let sheet = ss.getSheetByName(targetName);
  if (!sheet) {
    sheet = ss.insertSheet(targetName);
    sheet.appendRow(['ID', 'SRF', 'Reporter', 'Tanggal Report', 'Status', 'Lokasi', 'JSON_Data']);
    sheet.setFrozenRows(1);
  }
  return sheet;
}

function jsonResponse(payloadObj) {
  return ContentService
    .createTextOutput(JSON.stringify(payloadObj))
    .setMimeType(ContentService.MimeType.JSON);
}

function getSrfDataVersion_() {
  const props = PropertiesService.getScriptProperties();
  let version = props.getProperty(DATA_VERSION_KEY);
  if (!version) {
    version = String(Date.now()) + '-' + Utilities.getUuid();
    props.setProperty(DATA_VERSION_KEY, version);
  }
  return version;
}

function bumpSrfDataVersion_() {
  const version = String(Date.now()) + '-' + Utilities.getUuid();
  PropertiesService.getScriptProperties().setProperty(DATA_VERSION_KEY, version);
  return version;
}

function clearRecordsCache() {
  try {
    CacheService.getScriptCache().remove(CACHE_KEY);
  } catch (err) {}
  // Any successful database mutation changes this small version token.
  // Clients can poll the token instead of downloading every SRF record repeatedly.
  bumpSrfDataVersion_();
}

function normalizeUsername_(value) {
  return String(value || '').trim().toUpperCase().replace(/\s+/g, ' ');
}

function accountPropKey_(username, field) {
  return AUTH_PREFIX + normalizeUsername_(username).replace(/[^A-Z0-9]+/g, '_') + '_' + field;
}

function bytesToHex_(bytes) {
  return bytes.map(function(b) {
    const v = (b < 0 ? b + 256 : b).toString(16);
    return v.length === 1 ? '0' + v : v;
  }).join('');
}

function sha256Hex_(value) {
  const bytes = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    String(value),
    Utilities.Charset.UTF_8
  );
  return bytesToHex_(bytes);
}

function hashPin_(username, salt, pin, rounds) {
  // Iterated HMAC-SHA256 with a per-account random salt.
  // The lower round count is a deliberate speed/security trade-off for this
  // small internal app; login rate limiting remains enabled.
  const iterations = Math.max(1, Number(rounds) || PIN_HASH_ROUNDS);
  let value = normalizeUsername_(username) + ':' + String(salt) + ':' + String(pin);
  for (let i = 0; i < iterations; i++) {
    const signature = Utilities.computeHmacSha256Signature(
      value,
      String(salt),
      Utilities.Charset.UTF_8
    );
    value = Utilities.base64EncodeWebSafe(signature);
  }
  return value;
}

function constantTimeEquals_(left, right) {
  const a = String(left || '');
  const b = String(right || '');
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function generateTemporaryPin_() {
  const digest = Utilities.computeDigest(
    Utilities.DigestAlgorithm.SHA_256,
    Utilities.getUuid() + Utilities.getUuid(),
    Utilities.Charset.UTF_8
  );
  // Five digest bytes provide a 40-bit source before mapping to the 8-digit range.
  let n = 0;
  for (let i = 0; i < 5; i++) n = n * 256 + (digest[i] & 255);
  return String(10000000 + (n % 90000000));
}

function setAccountPin_(username, pin, mustChange) {
  const clean = normalizeUsername_(username);
  const value = String(pin || '');
  if (value.length < PIN_MIN_LENGTH || value.length > PIN_MAX_LENGTH) {
    throw new Error('PIN must contain ' + PIN_MIN_LENGTH + '–' + PIN_MAX_LENGTH + ' characters.');
  }
  const salt = Utilities.getUuid() + Utilities.getUuid();
  const hash = hashPin_(clean, salt, value, PIN_HASH_ROUNDS);
  const props = {};
  props[accountPropKey_(clean, 'SALT')] = salt;
  props[accountPropKey_(clean, 'HASH')] = hash;
  props[accountPropKey_(clean, 'ROUNDS')] = String(PIN_HASH_ROUNDS);
  props[accountPropKey_(clean, 'FORCE_CHANGE')] = mustChange ? 'true' : 'false';
  PropertiesService.getScriptProperties().setProperties(props, false);
}

function verifyPin_(username, pin) {
  const clean = normalizeUsername_(username);
  const props = PropertiesService.getScriptProperties();
  const salt = props.getProperty(accountPropKey_(clean, 'SALT'));
  const expected = props.getProperty(accountPropKey_(clean, 'HASH'));
  if (!salt || !expected) return false;

  // Existing accounts without a ROUNDS property were created with 12,000
  // iterations. Verify using their original setting, then transparently
  // rehash a successful login using the current 2,000-iteration setting.
  const storedRounds = Number(props.getProperty(accountPropKey_(clean, 'ROUNDS'))) || PIN_HASH_ROUNDS_LEGACY;
  const valid = constantTimeEquals_(hashPin_(clean, salt, pin, storedRounds), expected);
  if (!valid) return false;

  if (storedRounds !== PIN_HASH_ROUNDS) {
    const upgradedHash = hashPin_(clean, salt, pin, PIN_HASH_ROUNDS);
    const updates = {};
    updates[accountPropKey_(clean, 'HASH')] = upgradedHash;
    updates[accountPropKey_(clean, 'ROUNDS')] = String(PIN_HASH_ROUNDS);
    props.setProperties(updates, false);
  }
  return true;
}

function loginRateLimitKey_(username) {
  return 'SRF_LOGIN_FAIL_' + sha256Hex_(normalizeUsername_(username)).slice(0, 32);
}

function registerLoginFailure_(username) {
  const cache = CacheService.getScriptCache();
  const key = loginRateLimitKey_(username);
  const count = Number(cache.get(key) || 0) + 1;
  cache.put(key, String(count), LOGIN_FAIL_TTL_SEC);
  return count;
}

function clearLoginFailures_(username) {
  try { CacheService.getScriptCache().remove(loginRateLimitKey_(username)); } catch (err) {}
}

function newSessionToken_() {
  return Utilities.getUuid().replace(/-/g, '') +
    Utilities.getUuid().replace(/-/g, '') +
    Utilities.getUuid().replace(/-/g, '');
}

function cleanupExpiredSessions_() {
  const props = PropertiesService.getScriptProperties();
  const all = props.getProperties();
  const now = Date.now();
  Object.keys(all).forEach(function(key) {
    if (key.indexOf(SESSION_PREFIX) !== 0) return;
    try {
      const session = JSON.parse(all[key]);
      if (!session || Number(session.expiresAt) <= now) props.deleteProperty(key);
    } catch (err) {
      props.deleteProperty(key);
    }
  });
}

function issueSession_(username) {
  cleanupExpiredSessions_();
  const clean = normalizeUsername_(username);
  const token = newSessionToken_();
  const forceChange = PropertiesService.getScriptProperties()
    .getProperty(accountPropKey_(clean, 'FORCE_CHANGE')) === 'true';
  const session = {
    username: clean,
    role: SRF_ACCOUNTS[clean],
    issuedAt: Date.now(),
    expiresAt: Date.now() + SESSION_TTL_MS,
    mustChangePin: forceChange
  };
  PropertiesService.getScriptProperties().setProperty(
    SESSION_PREFIX + sha256Hex_(token),
    JSON.stringify(session)
  );
  return { token: token, session: session };
}

function readSession_(payload) {
  const token = String(payload && payload.token || '').trim();
  if (token.length < 32 || token.length > 256) {
    throw authError_('AUTH_REQUIRED', 'Sesi tidak ditemukan. Silakan login kembali.');
  }

  const props = PropertiesService.getScriptProperties();
  const key = SESSION_PREFIX + sha256Hex_(token);
  const raw = props.getProperty(key);
  if (!raw) throw authError_('AUTH_REQUIRED', 'Sesi tidak valid atau sudah berakhir. Silakan login kembali.');

  let session;
  try { session = JSON.parse(raw); } catch (err) { session = null; }
  if (!session || !SRF_ACCOUNTS[session.username] || Number(session.expiresAt) <= Date.now()) {
    props.deleteProperty(key);
    throw authError_('AUTH_REQUIRED', 'Sesi sudah berakhir. Silakan login kembali.');
  }

  // Re-read the role from server configuration; never trust a role in browser data.
  session.role = SRF_ACCOUNTS[session.username];
  session.mustChangePin =
    props.getProperty(accountPropKey_(session.username, 'FORCE_CHANGE')) === 'true';
  return { token: token, key: key, session: session };
}

function revokeSession_(sessionInfo) {
  if (sessionInfo && sessionInfo.key) {
    PropertiesService.getScriptProperties().deleteProperty(sessionInfo.key);
  }
}

function authError_(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function login_(payload) {
  if (PropertiesService.getScriptProperties().getProperty(AUTH_READY_KEY) !== 'true') {
    throw authError_('AUTH_NOT_INITIALIZED', 'Autentikasi server belum diinisialisasi. Jalankan initializeSrfSecurity() dari Apps Script editor.');
  }
  const username = normalizeUsername_(payload.username);
  const pin = String(payload.pin || '');
  if (!username || !SRF_ACCOUNTS[username]) {
    throw authError_('PIN_INVALID', 'Akun atau PIN tidak valid.');
  }

  const loginStartedAt = Date.now();
  const cache = CacheService.getScriptCache();
  const attempts = Number(cache.get(loginRateLimitKey_(username)) || 0);
  if (attempts >= LOGIN_FAIL_LIMIT) {
    throw authError_('RATE_LIMIT', 'Terlalu banyak percobaan login. Coba lagi dalam 15 menit.');
  }

  const verifyStartedAt = Date.now();
  const pinValid = verifyPin_(username, pin);
  const verifyPinMs = Date.now() - verifyStartedAt;
  if (!pinValid) {
    Logger.log('[SRF_LOGIN_TIMING] verifyPinMs=' + verifyPinMs + ' result=invalid');
    const failureCount = registerLoginFailure_(username);
    if (failureCount >= LOGIN_FAIL_LIMIT) {
      throw authError_('RATE_LIMIT', 'Terlalu banyak percobaan login. Coba lagi dalam 15 menit.');
    }
    throw authError_('PIN_INVALID', 'Akun atau PIN tidak valid.');
  }

  clearLoginFailures_(username);
  const issueStartedAt = Date.now();
  const issued = issueSession_(username);
  const issueSessionMs = Date.now() - issueStartedAt;
  const totalServerMs = Date.now() - loginStartedAt;
  Logger.log('[SRF_LOGIN_TIMING] verifyPinMs=' + verifyPinMs +
    ' issueSessionMs=' + issueSessionMs +
    ' totalServerMs=' + totalServerMs);
  return {
    status: 'ok',
    token: issued.token,
    username: issued.session.username,
    role: issued.session.role,
    mustChangePin: issued.session.mustChangePin,
    expiresAt: issued.session.expiresAt,
    // Non-sensitive performance measurements only; never include PIN/hash/session internals.
    diagnostics: {
      verifyPinMs: verifyPinMs,
      issueSessionMs: issueSessionMs,
      totalServerMs: totalServerMs
    }
  };
}

function changePin_(payload, sessionInfo) {
  const username = sessionInfo.session.username;
  const newPin = String(payload.newPin || '');
  if (newPin.length < PIN_MIN_LENGTH || newPin.length > PIN_MAX_LENGTH) {
    throw authError_('PIN_POLICY', 'PIN baru harus terdiri dari 6–32 karakter.');
  }
  if (!sessionInfo.session.mustChangePin) {
    const currentPin = String(payload.currentPin || '');
    if (!verifyPin_(username, currentPin)) {
      throw authError_('PIN_INVALID', 'PIN saat ini tidak sesuai.');
    }
  }

  setAccountPin_(username, newPin, false);
  revokeSession_(sessionInfo);
  const issued = issueSession_(username);
  return {
    status: 'ok',
    token: issued.token,
    username: issued.session.username,
    role: issued.session.role,
    mustChangePin: false,
    expiresAt: issued.session.expiresAt
  };
}

function isAdmin_(session) {
  return !!session && session.role === 'ADMIN';
}


// Checklist access: defaults deny for REPORTER; grants are persistent until ADMIN revokes.
const CHECKLIST_ACCESS_PREFIX = 'SRF_CHECKLIST_ACCESS_';
function checklistAccessFor_(username) {
  const clean = normalizeUsername_(username);
  const raw = PropertiesService.getScriptProperties().getProperty(CHECKLIST_ACCESS_PREFIX + clean);
  if (!raw) return { estimasi: false, aktual: false };
  try {
    const value = JSON.parse(raw) || {};
    return { estimasi: value.estimasi === true, aktual: value.aktual === true };
  } catch (err) { return { estimasi: false, aktual: false }; }
}
function setChecklistAccess_(username, access) {
  const clean = normalizeUsername_(username);
  if (SRF_ACCOUNTS[clean] !== 'REPORTER') throw authError_('BAD_REQUEST', 'Akses checklist hanya dapat diberikan kepada akun REPORTER.');
  const value = { estimasi: access.estimasi === true, aktual: access.aktual === true };
  PropertiesService.getScriptProperties().setProperty(CHECKLIST_ACCESS_PREFIX + clean, JSON.stringify(value));
  return value;
}
function checklistStageAllowed_(session, stage) {
  if (isAdmin_(session)) return true;
  const access = checklistAccessFor_(session.username);
  return access[stage] === true;
}

function recordOwners_(record) {
  if (!record || typeof record !== 'object') return [];
  const source = Array.isArray(record.reporters) ? record.reporters : [record.reporter];
  return [...new Set(source.map(normalizeUsername_).filter(Boolean))];
}


function serverDateJakarta_() {
  return Utilities.formatDate(new Date(), 'Asia/Jakarta', 'yyyy-MM-dd');
}

function checklistIdentityKey_(value) {
  return String(value || '').normalize('NFKC').trim().replace(/\s+/g, ' ').toLowerCase();
}

function checklistSrfKey_(value) {
  const matches = String(value || '').match(/\d+/g);
  return matches ? matches[matches.length - 1] : checklistIdentityKey_(value).replace(/\s+/g, '');
}

// Resolve and validate the original manually completed Estimasi record.
// The source must be stored server-side; client-supplied audit names/timestamps are never trusted.
function inheritedEstimasiSource_(item, recordById) {
  const sourceId = String(item && item.estimasiSourceId || '').trim();
  const source = sourceId && recordById ? recordById[sourceId] : null;
  if (!source || !source.estimasiDone || source.estimasiInherited === true) {
    throw authError_('BAD_REQUEST', 'Sumber checklist Estimasi lanjutan tidak valid atau belum memiliki Estimasi.');
  }

  if (checklistSrfKey_(source.srf) !== checklistSrfKey_(item.srf)) {
    throw authError_('BAD_REQUEST', 'Nomor SRF sumber Estimasi tidak sesuai dengan laporan lanjutan.');
  }

  const sameRequestor = checklistIdentityKey_(source.requestor) &&
    checklistIdentityKey_(source.requestor) === checklistIdentityKey_(item.requestor);
  const sameLocation = checklistIdentityKey_(source.location) &&
    checklistIdentityKey_(source.location) === checklistIdentityKey_(item.location);
  const sourceOwners = recordOwners_(source);
  const incomingOwners = recordOwners_(item);
  const sameReporter = sourceOwners.some(function(name) { return incomingOwners.indexOf(name) !== -1; });
  const sourceLinks = Array.isArray(source.linkedContinuationIds) ? source.linkedContinuationIds : [];
  const incomingLinks = Array.isArray(item.linkedContinuationIds) ? item.linkedContinuationIds : [];
  // Manual continuation writes both reciprocal links in one upsert batch.
  // During row-by-row validation one side may not have been written yet.
  const explicitlyLinked = sourceLinks.indexOf(item.id) !== -1 || incomingLinks.indexOf(source.id) !== -1;
  const sourceDates = (Array.isArray(source.reportDates) && source.reportDates.length ? source.reportDates : [source.reportDate])
    .map(function(value) { return String(value || '').trim(); }).filter(Boolean);
  const incomingDates = (Array.isArray(item.reportDates) && item.reportDates.length ? item.reportDates : [item.reportDate])
    .map(function(value) { return String(value || '').trim(); }).filter(Boolean);
  const hasDifferentReportDate = sourceDates.length > 0 && incomingDates.length > 0 &&
    !sourceDates.some(function(value) { return incomingDates.indexOf(value) !== -1; });
  const crossReporterContinue = /^continue\b/i.test(String(source.status || '').trim()) && hasDifferentReportDate;
  const stableFields = ['tagNumber', 'classification', 'design', 'scope'];
  const stableMismatch = stableFields.some(function(field) {
    const left = checklistIdentityKey_(source[field]);
    const right = checklistIdentityKey_(item[field]);
    return left && right && left !== right;
  });

  if ((!sameRequestor || !sameLocation) && !explicitlyLinked ||
      (!sameReporter && !crossReporterContinue && !explicitlyLinked) || stableMismatch) {
    throw authError_('BAD_REQUEST', 'Laporan tidak memenuhi identitas lanjutan kumulatif untuk mewarisi checklist Estimasi.');
  }
  return source;
}

function enforceChecklistAudit_(item, oldRecord, session, recordById) {
  const prior = oldRecord || {};
  ['estimasi','aktual'].forEach(function(stage) {
    const doneKey = stage + 'Done';
    const byKey = stage + 'By';
    const atKey = stage + 'At';
    const timestampKey = stage + 'Timestamp';
    const beforeDone = !!prior[doneKey];
    const afterDone = !!item[doneKey];

    if (!afterDone) {
      delete item[byKey];
      delete item[atKey];
      delete item[timestampKey];
      if (stage === 'estimasi') {
        delete item.estimasiInherited;
        delete item.estimasiSourceId;
      }
      return;
    }

    // Cumulative continuation inherits the original Estimasi audit, not today's uploader.
    if (stage === 'estimasi' && item.estimasiInherited === true) {
      // Keep legacy inherited records readable if they predate source-ID tracking.
      if (oldRecord && beforeDone && oldRecord.estimasiInherited === true && !item.estimasiSourceId) {
        if (prior[byKey]) item[byKey] = prior[byKey]; else delete item[byKey];
        if (prior[atKey]) item[atKey] = prior[atKey]; else delete item[atKey];
        if (prior[timestampKey]) item[timestampKey] = Number(prior[timestampKey]); else delete item[timestampKey];
        return;
      }
      const source = inheritedEstimasiSource_(item, recordById || {});
      if (source[byKey]) item[byKey] = source[byKey]; else delete item[byKey];
      if (source[atKey]) item[atKey] = source[atKey]; else delete item[atKey];
      if (source[timestampKey] && Number.isFinite(Number(source[timestampKey]))) {
        item[timestampKey] = Number(source[timestampKey]);
      } else {
        delete item[timestampKey];
      }
      item.estimasiSourceId = source.id;
      return;
    }

    // Only the authenticated server session can author a new checklist event.
    // Store a server-side epoch timestamp so the live race can enforce its WIB shift.
    // Existing audit attribution and timestamps are preserved when state is unchanged.
    if (!oldRecord || beforeDone !== afterDone) {
      item[byKey] = session.username;
      item[atKey] = serverDateJakarta_();
      item[timestampKey] = Date.now();
    } else {
      if (prior[byKey]) item[byKey] = prior[byKey];
      else delete item[byKey];
      if (prior[atKey]) item[atKey] = prior[atKey];
      else delete item[atKey];
      if (prior[timestampKey]) item[timestampKey] = Number(prior[timestampKey]);
      else delete item[timestampKey];
    }
  });

  // Prevent a client from backdating or impersonating checklist changes.
  item.checklistUpdatedAt = Date.now();
}

function stableJson_(value) {
  if (Array.isArray(value)) return value.map(stableJson_);
  if (value && typeof value === 'object') {
    const out = {};
    Object.keys(value).sort().forEach(function(key) { out[key] = stableJson_(value[key]); });
    return out;
  }
  return value;
}

function isChecklistOnlyUpdate_(oldRecord, newRecord) {
  if (!oldRecord || !newRecord) return false;
  const checklistKeys = new Set([
    'estimasiDone','aktualDone','estimasiBy','estimasiAt',
    'aktualBy','aktualAt','checklistUpdatedAt',
    'estimasiTimestamp','aktualTimestamp','estimasiInherited','estimasiSourceId'
  ]);
  const strip = function(value) {
    const copy = JSON.parse(JSON.stringify(value || {}));
    checklistKeys.forEach(function(key) { delete copy[key]; });
    return stableJson_(copy);
  };
  return JSON.stringify(strip(oldRecord)) === JSON.stringify(strip(newRecord)) &&
    (!!oldRecord.estimasiDone !== !!newRecord.estimasiDone ||
     !!oldRecord.aktualDone !== !!newRecord.aktualDone);
}

function isContinueStatus_(record) {
  const status = String(record && record.status || '').trim();
  return /^continue\b/i.test(status);
}

function isCompletedStatus_(record) {
  const status = String(record && record.status || '').trim();
  return /\\bcomplete(?:d)?\\b|selesai/i.test(status);
}

function latestReportDate_(record) {
  const values = Array.isArray(record && record.reportDates) && record.reportDates.length
    ? record.reportDates
    : [record && record.reportDate];
  const dates = values.map(function(value) { return String(value || '').trim(); })
    .filter(function(value) { return /^\\d{4}-\\d{2}-\\d{2}$/.test(value); });
  return dates.length ? dates[dates.length - 1] : '';
}

function enforceCompletionAudit_(item, oldRecord, session) {
  if (!isCompletedStatus_(item)) {
    delete item.statusCompletedBy;
    delete item.statusCompletedAt;
    return;
  }

  // Preserve the first completion audit once a record has reached Completed.
  if (isCompletedStatus_(oldRecord)) {
    const oldOwners = recordOwners_(oldRecord);
    item.statusCompletedBy = oldRecord.statusCompletedBy ||
      oldOwners[oldOwners.length - 1] || oldRecord.reporter || session.username;
    item.statusCompletedAt = oldRecord.statusCompletedAt ||
      latestReportDate_(oldRecord) || serverDateJakarta_();
    return;
  }

  // Newly completed reports use the reporter and report date supplied for this job,
  // after reporter ownership has already been normalized by the backend.
  const owners = recordOwners_(item);
  item.statusCompletedBy = owners[owners.length - 1] || item.reporter || session.username;
  item.statusCompletedAt = latestReportDate_(item) || serverDateJakarta_();
}

function assertCanWriteRecord_(session, oldRecord, newRecord) {
  if (isAdmin_(session)) return;

  const username = session.username;
  const oldOwners = recordOwners_(oldRecord);
  if (oldRecord && !newRecord) {
    // Deletion remains restricted to a sole owner; shared ownership is not delete authority.
    if (oldOwners.length !== 1 || oldOwners[0] !== username) {
      throw authError_('FORBIDDEN', 'Reporter hanya dapat menghapus SRF miliknya sendiri dan bukan SRF lintas-reporter.');
    }
    return;
  }

  if (oldRecord) {
    const isExistingOwner = oldOwners.indexOf(username) !== -1;
    if (!isExistingOwner && !isContinueStatus_(oldRecord)) {
      throw authError_('FORBIDDEN', 'SRF lintas-reporter hanya dapat diperbarui saat status reporter sebelumnya masih Continue.');
    }
    // Never drop existing owners from a record; append the authenticated reporter.
    newRecord.reporters = [...new Set(oldOwners.concat([username]))];
    newRecord.reporter = oldRecord.reporter || oldOwners[0] || username;
  }

  if (!newRecord) return;
  const newOwners = recordOwners_(newRecord);
  if (!oldRecord && (newOwners.length !== 1 || newOwners[0] !== username)) {
    throw authError_('FORBIDDEN', 'Reporter hanya dapat membuat SRF atas nama akunnya sendiri.');
  }
}

function readSheetIndex_(sheet) {
  const lastRow = sheet.getLastRow();
  const rowById = {};
  const recordById = {};
  if (lastRow < 2) return { lastRow: lastRow, rowById: rowById, recordById: recordById };

  const values = sheet.getRange(2, 1, lastRow - 1, 7).getValues();
  for (let i = 0; i < values.length; i++) {
    const id = String(values[i][0] || '').trim();
    if (!id) continue;
    rowById[id] = i + 2;
    const raw = values[i][6];
    if (typeof raw === 'string' && raw) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') recordById[id] = parsed;
      } catch (err) {}
    }
  }
  return { lastRow: lastRow, rowById: rowById, recordById: recordById };
}

function readAllRecords_(sheet) {
  const cached = CacheService.getScriptCache().get(CACHE_KEY);
  if (cached) {
    try { return JSON.parse(cached); } catch (err) {}
  }

  const lastRow = sheet.getLastRow();
  const records = [];
  if (lastRow > 1) {
    const values = sheet.getRange(2, 7, lastRow - 1, 1).getValues();
    for (let i = 0; i < values.length; i++) {
      const raw = values[i][0];
      if (typeof raw !== 'string' || !raw) continue;
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') records.push(parsed);
      } catch (err) {}
    }
  }
  const output = { status: 'ok', records: records };
  const serialized = JSON.stringify(output);
  if (serialized.length < 95000) {
    try { CacheService.getScriptCache().put(CACHE_KEY, serialized, CACHE_TTL_SEC); } catch (err) {}
  }
  return output;
}

/**
 * GET is intentionally disabled for SRF data.
 * All reads require an authenticated POST action containing a server-issued session token.
 */
function doGet(e) {
  return jsonResponse({
    status: 'error',
    code: 'AUTH_REQUIRED',
    message: 'Akses GET publik dinonaktifkan. Silakan login melalui SRF Management System.'
  });
}

function doPost(e) {
  let payload;
  try {
    payload = JSON.parse(e && e.postData && e.postData.contents || '{}');
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw authError_('BAD_REQUEST', 'Format permintaan tidak valid.');
    }

    const action = String(payload.action || '').trim();

    if (action === 'login') return jsonResponse(login_(payload));

    if (action === 'session') {
      const info = readSession_(payload);
      return jsonResponse({
        status: 'ok',
        username: info.session.username,
        role: info.session.role,
        mustChangePin: info.session.mustChangePin,
        expiresAt: info.session.expiresAt
      });
    }

    if (action === 'logout') {
      const info = readSession_(payload);
      revokeSession_(info);
      return jsonResponse({ status: 'ok' });
    }

    if (action === 'changePin') {
      const info = readSession_(payload);
      const lock = LockService.getScriptLock();
      if (!lock.tryLock(15000)) {
        throw authError_('SERVER_BUSY', 'Server sedang sibuk. Coba kembali beberapa detik lagi.');
      }
      try {
        return jsonResponse(changePin_(payload, info));
      } finally {
        lock.releaseLock();
      }
    }

    const sessionInfo = readSession_(payload);
    const session = sessionInfo.session;
    if (session.mustChangePin) {
      throw authError_('PIN_CHANGE_REQUIRED', 'Ubah PIN sementara sebelum mengakses data SRF.');
    }

    if (action === 'checklistAccess') {
      if (isAdmin_(session)) {
        const reporters = Object.keys(SRF_ACCOUNTS).filter(function(name) { return SRF_ACCOUNTS[name] === 'REPORTER'; });
        const access = {};
        reporters.forEach(function(name) { access[name] = checklistAccessFor_(name); });
        return jsonResponse({ status: 'ok', access: access, reporters: reporters });
      }
      return jsonResponse({ status: 'ok', access: checklistAccessFor_(session.username) });
    }

    if (action === 'setChecklistAccess') {
      if (!isAdmin_(session)) throw authError_('FORBIDDEN', 'Hanya ADMIN yang dapat mengatur akses checklist.');
      const target = normalizeUsername_(payload.username);
      const access = setChecklistAccess_(target, payload.access || {});
      return jsonResponse({ status: 'ok', username: target, access: access });
    }

    if (action === 'version') {
      return jsonResponse({ status: 'ok', version: getSrfDataVersion_() });
    }

    if (action === 'get') {
      const version = getSrfDataVersion_();
      const sheet = getSheet(SHEET_NAME);
      const output = readAllRecords_(sheet);
      output.version = version;
      return jsonResponse(output);
    }

    const lock = LockService.getScriptLock();
    if (!lock.tryLock(15000)) {
      throw authError_('SERVER_BUSY', 'Server sedang sibuk memproses pengguna lain. Silakan coba beberapa detik lagi.');
    }

    try {
      const sheet = getSheet(SHEET_NAME);
      const index = readSheetIndex_(sheet);

      if (action === 'checklistUpdate') {
        const id = String(payload.id || '').trim();
        const stage = String(payload.stage || '').trim().toLowerCase();
        const checked = payload.checked === true;
        if (!id || (stage !== 'estimasi' && stage !== 'aktual')) {
          throw authError_('BAD_REQUEST', 'ID SRF atau tahap checklist tidak valid.');
        }
        if (!checklistStageAllowed_(session, stage)) {
          throw authError_('FORBIDDEN', 'Akun ini tidak memiliki akses checklist ' + (stage === 'estimasi' ? 'Estimasi' : 'Aktual') + '. Hubungi ADMIN.');
        }
        const oldRecord = index.recordById[id] || null;
        if (!oldRecord) throw authError_('NOT_FOUND', 'Kartu SRF tidak ditemukan: ' + id);
        if (stage === 'aktual' && !/(?:^|\b)completed?\b/i.test(String(oldRecord.status || '').trim())) {
          throw authError_('FORBIDDEN', 'Checklist Aktual hanya dapat dicentang jika status SRF Completed.');
        }
        const updated = JSON.parse(JSON.stringify(oldRecord));
        const doneKey = stage + 'Done';
        const byKey = stage + 'By';
        const atKey = stage + 'At';
        const timestampKey = stage + 'Timestamp';
        updated[doneKey] = checked;
        if (stage === 'estimasi') {
          // A direct checkbox action is a new manual checklist event, not an inherited one.
          delete updated.estimasiInherited;
          delete updated.estimasiSourceId;
        }
        if (checked) {
          updated[byKey] = session.username;
          updated[atKey] = serverDateJakarta_();
          updated[timestampKey] = Date.now();
        } else {
          delete updated[byKey];
          delete updated[atKey];
          delete updated[timestampKey];
        }
        updated.checklistUpdatedAt = Date.now();
        const rowValues = [
          id,
          String(updated.srf || ''),
          (Array.isArray(updated.reporters) ? updated.reporters : [updated.reporter]).filter(Boolean).join(', '),
          (Array.isArray(updated.reportDates) ? updated.reportDates : [updated.reportDate]).filter(Boolean).join(', '),
          String(updated.status || ''),
          String(updated.location || ''),
          JSON.stringify(updated)
        ];
        sheet.getRange(index.rowById[id], 1, 1, 7).setValues([rowValues]);
        clearRecordsCache();
        return jsonResponse({ status: 'ok', updated: 1, record: updated });
      }

      if (action === 'upsert') {
        const items = Array.isArray(payload.records) ? payload.records : [];
        if (!items.length) return jsonResponse({ status: 'ok', updated: 0, inserted: 0 });

        const seenIds = {};
        items.forEach(function(item) {
          if (!item || !item.id) throw authError_('BAD_REQUEST', 'Setiap kartu SRF harus memiliki ID.');
          const id = String(item.id).trim();
          if (seenIds[id]) throw authError_('BAD_REQUEST', 'ID kartu duplikat dalam satu permintaan: ' + id);
          seenIds[id] = true;
          const oldRecord = index.recordById[id] || null;

          // Stamp the authenticated reporter identity BEFORE ownership validation.
          // Submitted report text/metadata must not decide the owner of a new or updated record.
          if (!isAdmin_(session)) {
            if (!oldRecord) {
              item.reporters = [session.username];
              item.reporter = session.username;
            } else if (recordOwners_(oldRecord).length === 1 &&
                       recordOwners_(oldRecord)[0] === session.username) {
              item.reporters = recordOwners_(oldRecord);
              item.reporter = oldRecord.reporter || session.username;
            }
          }
          const checklistOnlyCrossOwner = !isAdmin_(session) &&
            oldRecord && recordOwners_(oldRecord).indexOf(session.username) === -1 &&
            isChecklistOnlyUpdate_(oldRecord, item);

          ['estimasi','aktual'].forEach(function(stage) {
            const doneKey = stage + 'Done';
            const priorDone = !!(oldRecord && oldRecord[doneKey]);
            const requestedDone = !!item[doneKey];
            if (requestedDone && !priorDone && !(stage === 'estimasi' && item.estimasiInherited === true) && !checklistStageAllowed_(session, stage)) {
              throw authError_('FORBIDDEN', 'Akun ini tidak memiliki akses checklist ' + (stage === 'estimasi' ? 'Estimasi' : 'Aktual') + '. Hubungi ADMIN.');
            }
          });
          if (checklistOnlyCrossOwner) {
            // Checklist-authorized reporters may update only checklist flags on any
            // shared SRF; ownership metadata remains unchanged.
            item.reporters = recordOwners_(oldRecord);
            item.reporter = oldRecord.reporter || recordOwners_(oldRecord)[0] || '';
          } else {
            assertCanWriteRecord_(session, oldRecord, item);
          }
          enforceChecklistAudit_(item, oldRecord, session, index.recordById);
          enforceCompletionAudit_(item, oldRecord, session);
          // Make earlier records in the same batch available as authoritative sources
          // to a later cumulative continuation in that same upload.
          index.recordById[id] = JSON.parse(JSON.stringify(item));
        });

        const newRows = [];
        let updated = 0;
        items.forEach(function(item) {
          const id = String(item.id).trim();
          const rowValues = [
            id,
            String(item.srf || ''),
            (Array.isArray(item.reporters) ? item.reporters : [item.reporter]).filter(Boolean).join(', '),
            (Array.isArray(item.reportDates) ? item.reportDates : [item.reportDate]).filter(Boolean).join(', '),
            String(item.status || ''),
            String(item.location || ''),
            JSON.stringify(item)
          ];
          const targetRow = index.rowById[id];
          if (targetRow) {
            sheet.getRange(targetRow, 1, 1, 7).setValues([rowValues]);
            updated++;
          } else {
            newRows.push(rowValues);
          }
        });

        if (newRows.length) {
          const insertStartRow = sheet.getLastRow() + 1;
          sheet.getRange(insertStartRow, 1, newRows.length, 7).setValues(newRows);
        }

        clearRecordsCache();
        return jsonResponse({ status: 'ok', updated: updated, inserted: newRows.length });

      } else if (action === 'delete') {
        const ids = Array.isArray(payload.ids) ? [...new Set(payload.ids.map(String))] : [];
        if (!ids.length) return jsonResponse({ status: 'ok', deleted: 0 });

        ids.forEach(function(id) {
          const oldRecord = index.recordById[id];
          if (!oldRecord) throw authError_('NOT_FOUND', 'Kartu SRF tidak ditemukan: ' + id);
          assertCanWriteRecord_(session, oldRecord, null);
        });

        const rowNumbers = ids.map(id => index.rowById[id]).sort(function(a,b){return b-a;});
        rowNumbers.forEach(function(rowNumber) { sheet.deleteRow(rowNumber); });
        clearRecordsCache();
        return jsonResponse({ status: 'ok', deleted: rowNumbers.length });

      } else if (action === 'clear') {
        if (!isAdmin_(session)) throw authError_('FORBIDDEN', 'Hanya TIM INPUT atau KEVIN yang dapat menghapus seluruh database.');
        const lastRow = sheet.getLastRow();
        if (lastRow > 1) sheet.deleteRows(2, lastRow - 1);
        clearRecordsCache();
        return jsonResponse({ status: 'ok' });

      } else if (action === 'archive') {
        if (!isAdmin_(session)) throw authError_('FORBIDDEN', 'Hanya TIM INPUT atau KEVIN yang dapat mengarsipkan data.');
        const yearMonth = String(payload.yearMonth || '').trim();
        if (!/^\d{4}-\d{2}$/.test(yearMonth)) {
          throw authError_('BAD_REQUEST', 'Format bulan arsip harus YYYY-MM.');
        }

        const lastRow = sheet.getLastRow();
        if (lastRow < 2) return jsonResponse({ status: 'ok', archivedCount: 0 });

        const allValues = sheet.getRange(2, 1, lastRow - 1, 7).getValues();
        const archiveSheet = getSheet(ARCHIVE_PREFIX + yearMonth);
        const rowsToArchive = [];
        const rowIndicesToDelete = [];
        for (let i = 0; i < allValues.length; i++) {
          const dateCol = String(allValues[i][3] || '');
          if (dateCol.indexOf(yearMonth) !== -1) {
            rowsToArchive.push(allValues[i]);
            rowIndicesToDelete.push(i + 2);
          }
        }
        if (rowsToArchive.length) {
          const archStartRow = archiveSheet.getLastRow() + 1;
          archiveSheet.getRange(archStartRow, 1, rowsToArchive.length, 7).setValues(rowsToArchive);
          for (let j = rowIndicesToDelete.length - 1; j >= 0; j--) {
            sheet.deleteRow(rowIndicesToDelete[j]);
          }
        }
        clearRecordsCache();
        return jsonResponse({ status: 'ok', archivedCount: rowsToArchive.length });
      }

      throw authError_('BAD_REQUEST', 'Aksi tidak dikenali: ' + action);
    } finally {
      lock.releaseLock();
    }

  } catch (err) {
    return jsonResponse({
      status: 'error',
      code: err && err.code ? err.code : 'SERVER_ERROR',
      message: err && err.message ? err.message : String(err)
    });
  }
}
