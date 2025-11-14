/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

import { XPCOMUtils } from "resource://gre/modules/XPCOMUtils.sys.mjs";
import { CommonUtils } from "resource://services-common/utils.sys.mjs";
import { Credentials } from "resource://gre/modules/Credentials.sys.mjs";

const lazy = {};

ChromeUtils.defineESModuleGetters(lazy, {
  CryptoUtils: "moz-src:///services/crypto/modules/utils.sys.mjs",
  KeyStorage: "resource://gre/modules/KeyStorage.sys.mjs",
});

XPCOMUtils.defineLazyPreferenceGetter(
  lazy,
  "storageEncryptionEnabled",
  "security.storage.encryption.enabled",
  false
);

XPCOMUtils.defineLazyPreferenceGetter(
  lazy,
  "keystoreEnabled",
  "security.storage.keystore.enabled",
  false
);


/**
 * The expected size of the derived sync key in bytes.
 * BulkKeyBundle expects 64 bytes (32 for encryption key + 32 for HMAC key).
 * This is the same as the size used in FxAccountsKeys._deriveSyncKey.
 */
const SYNC_KEY_SIZE_BYTES = 2 * 32;

/**
 * HKDF context string for extending the sync secret to full key size.
 * This is the same as the context string used in FxAccountsKeys._deriveSyncKey.
 */
const SYNC_KEY_EXTENSION_CONTEXT = Credentials.constants.PROTOCOL_VERSION + "enterprise_sync_extension";

import { Log } from "resource://gre/modules/Log.sys.mjs";

const log = Log.repository.getLogger("Sync.EnterpriseKeys");
log.manageLevelFromPref("services.sync.log.logger.identity");

/**
 * Check if the enterprise keystore is available.
 *
 * @returns {boolean} True if keystore infrastructure is enabled
 */
export function isEnterpriseKeyManagementEnabled() {
  return lazy.storageEncryptionEnabled && lazy.keystoreEnabled;
}

/**
 * Load and decrypt the enterprise-managed sync key from the keystore.
 * @returns {Promise<string>} A 64-byte sync key as a byte string
 * @throws {Error} If keystore loading, decryption, or key derivation fails
 */
export async function loadEnterpriseSyncKey() {
  log.debug("Loading enterprise sync key from keystore");

  // Load and decrypt the sync secret from keystore
  const syncSecretBytes = await lazy.KeyStorage.loadAndDecryptKey("sync");

  // BulkKeyBundle expects 64 bytes (32 for encryption + 32 for HMAC)
  // The stored secret is 32 bytes, so we need to extend it
  const syncKey64 = new Uint8Array(SYNC_KEY_SIZE_BYTES);
  syncKey64.set(new Uint8Array(syncSecretBytes), 0);

  // Use HKDF to derive the remaining 32 bytes from the same secret
  if (syncSecretBytes.byteLength < SYNC_KEY_SIZE_BYTES) {
    const additionalBytes = await lazy.CryptoUtils.hkdf(
      new Uint8Array(syncSecretBytes),
      undefined,
      CommonUtils.stringToBytes(SYNC_KEY_EXTENSION_CONTEXT),
      SYNC_KEY_SIZE_BYTES - syncSecretBytes.byteLength
    );
    syncKey64.set(
      new Uint8Array(additionalBytes),
      syncSecretBytes.byteLength
    );
  }

  // Convert to byte string format expected by BulkKeyBundle
  const keyByteString = CommonUtils.arrayBufferToByteString(syncKey64);

  log.debug("Successfully loaded and derived enterprise sync key");
  return keyByteString;
}

/**
 * Attempt to load the enterprise sync key, with error handling.
 * @returns {Promise<string|null>} The sync key as a byte string, or null on failure
 */
export async function tryLoadEnterpriseSyncKey() {
  if (!isEnterpriseKeyManagementEnabled()) {
    return null;
  }

  try {
    return await loadEnterpriseSyncKey();
  } catch (error) {
    log.warn(
      `Failed to load enterprise sync key, will fall back to kB derivation: ${error}`
    );
    return null;
  }
}

