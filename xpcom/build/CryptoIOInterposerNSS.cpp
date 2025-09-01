/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "CryptoIOInterposer.h"

#if defined(XP_WIN) || defined(XP_MACOSX)

#include <stdio.h>
#include <cstring>
#include <cmath>

// For printf_stderr
#include "prprf.h"

// NSS headers for AES-GCM encryption
#include "pkcs11t.h"
#include "seccomon.h"
#include "pk11pub.h"
#include "nss.h"
#include "secitem.h"

namespace {

// AES-GCM encryption constants
static const uint32_t AES_GCM_KEY_SIZE = 32;  // 256-bit key
static const uint32_t AES_GCM_NONCE_SIZE = 12; // 96-bit nonce
static const uint32_t AES_GCM_TAG_SIZE = 16;   // 128-bit tag

// Hardcoded AES key for now (256-bit)
static const uint8_t HARDCODED_AES_KEY[AES_GCM_KEY_SIZE] = {
  0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
  0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
  0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
};

static PK11SymKey* gAESKey = nullptr;

} // anonymous namespace

namespace mozilla {

// Block size for encrypted files on disk (10kB for better performance)
static const size_t CRYPTO_BLOCK_SIZE = 10240;

// Get AES-GCM overhead size
uint32_t GetAESGCMOverhead() {
  return AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE;
}

// Get the block size used for encryption
size_t GetCryptoBlockSize() {
  return CRYPTO_BLOCK_SIZE;
}

// Get the payload size per block (block size minus encryption overhead)
size_t GetCryptoBlockPayloadSize() {
  return CRYPTO_BLOCK_SIZE - GetAESGCMOverhead();
}

// Compute which blocks need to be accessed for a given offset and length
void ComputeBlocks(size_t aLength, size_t aOffset, size_t* aFirstBlock, size_t* aLastBlock) {
  // Compute blocks based on payload size - each block on disk contains
  // GetCryptoBlockPayloadSize() bytes of actual data
  size_t blockPayloadSize = GetCryptoBlockPayloadSize();
  size_t firstBlock = std::floor((double)aOffset / (double)blockPayloadSize);
  size_t lastBlock  = std::floor(((double)aOffset + (double)aLength - 1.0) / (double)blockPayloadSize);

  *aFirstBlock = firstBlock;
  *aLastBlock = lastBlock;
}

// Calculate total size needed to access a range of blocks
size_t GetBlocksAccessSize(size_t aFirstBlock, size_t aLastBlock) {
  return (aLastBlock - aFirstBlock + 1) * CRYPTO_BLOCK_SIZE;
}

// Initialize NSS and create AES key
bool InitializeAESKey() {
  if (gAESKey != nullptr) {
    return true; // Already initialized
  }

  // Initialize NSS if not already initialized
  if (!NSS_IsInitialized()) {
    printf_stderr("CryptoIOInterposerNSS: NSS not initialized, attempting manual initialization...\n");
    SECStatus rv = NSS_NoDB_Init(nullptr);
    if (rv != SECSuccess) {
      printf_stderr("CryptoIOInterposerNSS: Failed to initialize NSS manually\n");
      return false;
    }
    printf_stderr("CryptoIOInterposerNSS: NSS manually initialized successfully\n");
  }

  // NSS should already be initialized by the time we get here
  PK11SlotInfo* slot = PK11_GetInternalSlot();
  if (!slot) {
    return false;
  }

  SECItem keyItem = {siBuffer, const_cast<uint8_t*>(HARDCODED_AES_KEY), AES_GCM_KEY_SIZE};
  gAESKey = PK11_ImportSymKey(slot, CKM_AES_GCM, PK11_OriginUnwrap, CKA_ENCRYPT, &keyItem, nullptr);

  PK11_FreeSlot(slot);
  return (gAESKey != nullptr);
}

// Clean up AES key
void CleanupAESKey() {
  if (gAESKey) {
    PK11_FreeSymKey(gAESKey);
    gAESKey = nullptr;
  }
}

// AES-GCM encryption
// Input: plaintext of 'inputBytes' length
// Output: buffer containing (nonce | ciphertext | tag)
// Returns: total output size, or 0 on failure
size_t AESGCMEncrypt(const void* plaintext, size_t inputBytes, void* output, size_t maxOutputBytes) {
  if (!InitializeAESKey()) {
    return 0;
  }

  // Check output buffer size
  size_t requiredSize = inputBytes + GetAESGCMOverhead();
  if (maxOutputBytes < requiredSize) {
    return 0;
  }

  uint8_t* outBuf = static_cast<uint8_t*>(output);
  uint8_t* nonce = outBuf;
  uint8_t* ciphertext = outBuf + AES_GCM_NONCE_SIZE;

  // Generate random nonce
  if (PK11_GenerateRandom(nonce, AES_GCM_NONCE_SIZE) != SECSuccess) {
    return 0;
  }

  // Set up GCM parameters
  CK_GCM_PARAMS gcm_params;
  gcm_params.pIv = nonce;
  gcm_params.ulIvLen = AES_GCM_NONCE_SIZE;
  gcm_params.ulIvBits = AES_GCM_NONCE_SIZE * 8;
  gcm_params.ulTagBits = AES_GCM_TAG_SIZE * 8;
  gcm_params.pAAD = nullptr;
  gcm_params.ulAADLen = 0;

  SECItem paramsItem = {siBuffer, reinterpret_cast<unsigned char*>(&gcm_params), sizeof(CK_GCM_PARAMS)};

  // Encrypt (output will be ciphertext + tag)
  unsigned int outLen = 0;
  SECStatus rv = PK11_Encrypt(gAESKey, CKM_AES_GCM, &paramsItem,
                             ciphertext, &outLen, inputBytes + AES_GCM_TAG_SIZE,
                             static_cast<const unsigned char*>(plaintext), inputBytes);

  if (rv != SECSuccess) {
    return 0;
  }

  return requiredSize;
}

// AES-GCM decryption
// Input: buffer containing (nonce | ciphertext | tag)
// Output: plaintext
// Returns: plaintext size, or 0 on failure
size_t AESGCMDecrypt(const void* input, size_t inputBytes, void* plaintext, size_t maxPlaintextBytes) {
  if (!InitializeAESKey()) {
    return 0;
  }

  // Check minimum input size
  if (inputBytes < GetAESGCMOverhead()) {
    return 0;
  }

  size_t plaintextSize = inputBytes - GetAESGCMOverhead();
  if (maxPlaintextBytes < plaintextSize) {
    return 0;
  }

  const uint8_t* inBuf = static_cast<const uint8_t*>(input);
  const uint8_t* nonce = inBuf;
  const uint8_t* ciphertext = inBuf + AES_GCM_NONCE_SIZE;

  // Set up GCM parameters
  CK_GCM_PARAMS gcm_params;
  gcm_params.pIv = const_cast<uint8_t*>(nonce);
  gcm_params.ulIvLen = AES_GCM_NONCE_SIZE;
  gcm_params.ulIvBits = AES_GCM_NONCE_SIZE * 8;
  gcm_params.ulTagBits = AES_GCM_TAG_SIZE * 8;
  gcm_params.pAAD = nullptr;
  gcm_params.ulAADLen = 0;

  SECItem paramsItem = {siBuffer, reinterpret_cast<unsigned char*>(&gcm_params), sizeof(CK_GCM_PARAMS)};

  // Decrypt
  unsigned int outLen = 0;
  SECStatus rv = PK11_Decrypt(gAESKey, CKM_AES_GCM, &paramsItem,
                             static_cast<unsigned char*>(plaintext), &outLen, maxPlaintextBytes,
                             ciphertext, inputBytes - AES_GCM_NONCE_SIZE);

  if (rv != SECSuccess) {
    return 0;
  }

  return outLen;
}

} // namespace mozilla

#endif // defined(XP_WIN) || defined(XP_MACOSX)
