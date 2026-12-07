/** `FAIL TAGMSG` codes that belong to call signalling (reported by the call
 * UI rather than as generic errors). */
export const CALL_FAIL_CODES: ReadonlySet<string> = new Set([
  'INVALID_CALL',
  'CALL_NOT_ALLOWED',
  'CALL_UNAVAILABLE',
  'CALL_ENDED',
  'NO_SUCH_CALL',
  'CALL_LIMIT',
  'RATE_LIMITED',
  'ACCOUNT_REQUIRED',
]);
