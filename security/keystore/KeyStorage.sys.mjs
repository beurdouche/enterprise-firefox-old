/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/. */

const KEYSTORE_MAGIC = "# mozilla secure key storage\n";
const KEYSTORE_FILENAME = "keystore.enc";

const lazy = {};

ChromeUtils.defineESModuleGetters(lazy, {
  CommonUtils: "resource://services-common/utils.sys.mjs",
  LoginManagerCrypto_SDR: "resource://gre/modules/crypto-SDR.sys.mjs",
});

export var KeyStorage = {
  init() {
    // Load the PK11 token
    const tokenDB = Cc["@mozilla.org/security/pk11tokendb;1"].getService(
      Ci.nsIPK11TokenDB
    );

    let pk11token;
    try {
      pk11token = tokenDB.getInternalKeyToken();
    } catch (e) {
      console.error("KeyStorage.init: Error getting PK11 token: " + e);
      return;
    }

    try {
      pk11token.login();
    } catch (e) {
      console.error(
        "KeyStorage.init: Error getting logging in PK11 token: " + e
      );
    }
  },

  /**
   * Get the keystore file path
   * @returns {nsIFile} The keystore file
   */
  async _getKeystoreFile() {
    const profileDir = PathUtils.profileDir;
    if (!profileDir) {
      throw new Error("Profile directory not available");
    }

    const bikeshedPath = PathUtils.join(profileDir, "bikeshed");

    // Create bikeshed directory if it doesn't exist
    try {
      await IOUtils.makeDirectory(bikeshedPath, { ignoreExisting: true });
    } catch (e) {
      console.error("KeyStorage: Failed to create bikeshed directory: " + e);
      throw e;
    }

    return PathUtils.join(bikeshedPath, KEYSTORE_FILENAME);
  },

  /**
   * Create the keystore file with magic header
   */
  async createKeyStoreFile() {
    const keystorePath = await this._getKeystoreFile();

    try {
      // Check if file already exists
      const exists = await IOUtils.exists(keystorePath);
      if (exists) {
        console.log("KeyStorage: keystore.enc already exists");
        return;
      }

      // Create file with magic header
      await IOUtils.writeUTF8(keystorePath, KEYSTORE_MAGIC);
      console.log("KeyStorage: Created keystore.enc with magic header");
    } catch (e) {
      console.error("KeyStorage: Failed to create keystore file: " + e);
      throw e;
    }
  },

  /**
   * Fetch an entry from the keystore
   * @param {string} identifier - The entry identifier
   * @returns {string} The entry data
   */
  async fetchEntry(identifier) {
    const keystorePath = await this._getKeystoreFile();

    try {
      // Check if file exists
      const exists = await IOUtils.exists(keystorePath);
      if (!exists) {
        throw new Error("Keystore file does not exist");
      }

      // Read file contents
      const fileContents = await IOUtils.readUTF8(keystorePath);

      // Verify magic header
      if (!fileContents.startsWith(KEYSTORE_MAGIC)) {
        throw new Error("Invalid keystore file: missing magic header");
      }

      // Search for the key
      const needle = identifier + ":";
      const keyLocation = fileContents.indexOf(needle);

      if (keyLocation === -1) {
        throw new Error(`Key not found: ${identifier}`);
      }

      // Read until newline
      const dataStart = keyLocation + needle.length;
      const newlinePos = fileContents.indexOf("\n", dataStart);

      if (newlinePos === -1) {
        throw new Error("Keystore file corrupted: missing newline");
      }

      const data = fileContents.substring(dataStart, newlinePos);

      if (data.length === 0) {
        throw new Error("Keystore file corrupted: empty key data");
      }

      return data;
    } catch (e) {
      console.error(`KeyStorage: Failed to load key "${identifier}": ${e}`);
      throw e;
    }
  },

  /**
   * Store an entry to the keystore
   * @param {string} identifier - The entry identifier
   * @param {string} data - The entry data to store
   */
  async storeEntry(identifier, data) {
    const keystorePath = await this._getKeystoreFile();

    try {
      // Check if file exists, if not create it with magic header
      const exists = await IOUtils.exists(keystorePath);

      let needsMagic = !exists;

      // Build the entry line
      const entryLine = `${identifier}:${data}\n`;
      let content = "";

      if (needsMagic) {
        content = KEYSTORE_MAGIC;
      }
      content += entryLine;

      // Append to file
      if (needsMagic) {
        await IOUtils.writeUTF8(keystorePath, content);
      } else {
        await IOUtils.writeUTF8(keystorePath, content, { mode: "append" });
      }

      console.log(`KeyStorage: Stored entry "${identifier}" to keystore`);
    } catch (e) {
      console.error(`KeyStorage: Failed to store entry "${identifier}": ${e}`);
      throw e;
    }
  },

  /**
   * Encrypt and store a key to disk using NSS SecretDecoderRing (PK11SDR)
   * @param {string} identifier - The key identifier
   * @param {Uint8Array} keyBytes - The raw key bytes to encrypt and store
   */
  async encryptAndStoreKey(identifier, keyBytes) {
    try {
      // Convert raw bytes to base64url for serialization
      const base64urlKey = lazy.CommonUtils.arrayBufferToBase64URL(keyBytes.buffer);

      // Encrypt using NSS SecretDecoderRing
      const cryptoSDR = new lazy.LoginManagerCrypto_SDR();
      const base64EncryptedKey = cryptoSDR.encrypt(base64urlKey);

      // Store the base64-encoded encrypted key
      await this.storeEntry(identifier, base64EncryptedKey);

      console.log(`KeyStorage: Encrypted and stored key "${identifier}"`);
    } catch (e) {
      console.error(`KeyStorage: Failed to encrypt and store key "${identifier}": ${e}`);
      throw e;
    }
  },

  /**
   * Load and decrypt a key from disk using NSS SecretDecoderRing (PK11SDR)
   * @param {string} identifier - The key identifier
   * @returns {ArrayBuffer} The decrypted key as raw bytes
   */
  async loadAndDecryptKey(identifier) {
    try {
      // Load the base64-encoded encrypted key from keystore
      const base64EncryptedKey = await this.fetchEntry(identifier);

      // Decrypt using NSS SecretDecoderRing
      const cryptoSDR = new lazy.LoginManagerCrypto_SDR();
      const base64urlKey = cryptoSDR.decrypt(base64EncryptedKey);

      // Decode from base64url to raw bytes
      const keyBytes = ChromeUtils.base64URLDecode(base64urlKey, {
        padding: "reject",
      });

      console.log(`KeyStorage: Loaded and decrypted key "${identifier}"`);
      return keyBytes;
    } catch (e) {
      console.error(`KeyStorage: Failed to load and decrypt key "${identifier}": ${e}`);
      throw e;
    }
  },
};
