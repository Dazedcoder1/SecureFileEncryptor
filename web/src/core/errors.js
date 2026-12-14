import { N_ } from './text.js';

/** Errors raised by the core. `code` is stable; `message` is shown to people. */
export class SfeError extends Error {
  /**
   * @param {string} code one of: invalid-format, unsupported, wrong-password,
   *   corrupted, cancelled, kdf, too-large, invalid-key, not-recipient, wrong-mode
   * @param {string} message
   */
  constructor(code, message) {
    super(message);
    this.name = 'SfeError';
    this.code = code;
  }
}

export const invalidFormat = (msg = N_('This is not a file encrypted by Secure File Encryptor.')) =>
  new SfeError('invalid-format', msg);
export const unsupported = (msg) => new SfeError('unsupported', msg);
export const wrongPassword = () => new SfeError('wrong-password', N_('The password is incorrect for this file.'));
export const corrupted = (msg = N_('The file is damaged or was modified after it was encrypted.')) =>
  new SfeError('corrupted', msg);
export const invalidKey = (msg) => new SfeError('invalid-key', msg);
export const notRecipient = (msg = N_('This file was not encrypted for your key.')) => new SfeError('not-recipient', msg);
export const wrongMode = (msg) => new SfeError('wrong-mode', msg);
export const cancelled = () => new SfeError('cancelled', N_('Cancelled.'));

/** Throw if the signal has been aborted. */
export function checkCancel(signal) {
  if (signal && signal.aborted) throw cancelled();
}
