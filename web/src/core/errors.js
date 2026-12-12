/** Errors raised by the core. `code` is stable; `message` is shown to people. */
export class SfeError extends Error {
  /**
   * @param {string} code one of: invalid-format, unsupported, wrong-password,
   *   corrupted, cancelled, kdf, too-large
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = 'SfeError';
    this.code = code;
  }
}

export const invalidFormat = (msg = 'This is not a file encrypted by Secure File Encryptor.') =>
  new SfeError('invalid-format', msg);
export const unsupported = (msg) => new SfeError('unsupported', msg);
export const wrongPassword = () => new SfeError('wrong-password', 'The password is incorrect for this file.');
export const corrupted = (msg = 'The file is damaged or was modified after it was encrypted.') =>
  new SfeError('corrupted', msg);
export const cancelled = () => new SfeError('cancelled', 'Cancelled.');

/** Throw if the signal has been aborted. */
export function checkCancel(signal) {
  if (signal && signal.aborted) throw cancelled();
}
