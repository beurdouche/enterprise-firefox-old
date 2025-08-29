/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Only compile this file on macOS when XP_MACOSX is defined
#if defined(XP_MACOSX)

#include "CryptoIOInterposer.h"

#include <stdio.h>
#include <cmath>
#include <algorithm>

#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <stdarg.h>
#include <cstdlib>
#include <cstring>
#include <string.h>

// For RTLD_NEXT on macOS
#ifndef RTLD_NEXT
#define RTLD_NEXT ((void *) -1)
#endif

// Include mach_override for x64, use interposition for ARM64
#ifndef __aarch64__
#  include "mach_override.h"
#endif

#include "mozilla/Assertions.h"
#include "mozilla/ClearOnShutdown.h"
#include "mozilla/IOInterposer.h"
#include "mozilla/Mutex.h"
#include "mozilla/TimeStamp.h"
#include "mozilla/UniquePtr.h"
#include "nsTArray.h"
#include "nsString.h"
#include "nsReadableUtils.h"
#include "nsCRTGlue.h"
#include "nsLiteralString.h"

// NSS encryption functions are in CryptoIOInterposerNSS.cpp

namespace {

// Keep track of cryptoed state. Notice that there is no reason to lock access
// to this variable as it's only changed in InitCryptoIOInterposer and
// ClearCryptoIOInterposer which may only be called on the main-thread when no
// other threads are running.
static bool sIOCryptoed = false;

// AES-GCM constants and functions are now in CryptoIOInterposerNSS.cpp

/************************ Internal System Call Declarations ************************/

/*
 * Function pointer declaration for system calls we want to intercept
 */
typedef int (*open_t)(const char* pathname, int flags, ...);
typedef int (*close_t)(int fd);
typedef ssize_t (*read_t)(int fd, void* buf, size_t count);
typedef ssize_t (*write_t)(int fd, const void* buf, size_t count);
typedef ssize_t (*pread_t)(int fd, void* buf, size_t count, off_t offset);
typedef ssize_t (*pwrite_t)(int fd, const void* buf, size_t count, off_t offset);

/*************************** Auxiliary Declarations ***************************/

// Track file descriptors of interest (files under the profile directory)
std::unordered_map<int, nsString> fdHandlesOfInterest{};

// Original function pointers
static open_t gOriginalOpen = nullptr;
static close_t gOriginalClose = nullptr;
static read_t gOriginalRead = nullptr;
static write_t gOriginalWrite = nullptr;
static pread_t gOriginalPread = nullptr;
static pwrite_t gOriginalPwrite = nullptr;

// Block sizes are now defined in shared CryptoIOInterposerNSS.cpp

bool IsFileUnderProfile(const char* aFilename) {
  if (mozilla::profileRoot.Length() == 0) {
    return false;
  }
  
  // TODO: Implement proper string comparison
  // For now, just check if profileRoot is non-empty (basic stub implementation)
  // The actual file path checking can be refined later
  return true;  // Temporarily track all files when profile encryption is enabled
}

bool isFdTracked(int aFd) {
  return fdHandlesOfInterest.find(aFd) != fdHandlesOfInterest.end();
}

// Legacy encrypt/decrypt functions removed - only real AES-GCM encryption is used via mozilla::AESGCMEncrypt/AESGCMDecrypt

/*************************** Interposed System Calls ***************************/

// Interposed open function
static int InterposedOpen(const char* pathname, int flags, ...) {
  mode_t mode = 0;
  if (flags & O_CREAT) {
    va_list args;
    va_start(args, flags);
    mode = (mode_t)va_arg(args, int);  // mode_t gets promoted to int in varargs
    va_end(args);
  }

  // Call original open
  int fd = gOriginalOpen(pathname, flags, mode);
  
  if (fd != -1 && IsFileUnderProfile(pathname)) {
    nsString filename;
    CopyUTF8toUTF16(mozilla::MakeStringSpan(pathname), filename);
    fdHandlesOfInterest[fd] = filename;
    
    // Debug output (can be removed later)
    printf_stderr("CryptoIOInterposer: Tracking fd %d for file %s\n", fd, pathname);
  }
  
  return fd;
}

// Interposed close function
static int InterposedClose(int fd) {
  if (isFdTracked(fd)) {
    fdHandlesOfInterest.erase(fd);
    printf_stderr("CryptoIOInterposer: Stopped tracking fd %d\n", fd);
  }
  
  return gOriginalClose(fd);
}

// Block computation functions are now in shared CryptoIOInterposerNSS.cpp

// Interposed read function with AES-GCM decryption
static ssize_t InterposedRead(int fd, void* buf, size_t count) {
  if (!isFdTracked(fd)) {
    return gOriginalRead(fd, buf, count);
  }

  printf_stderr("CryptoIOInterposer: Encrypted read %zu bytes from tracked fd %d\n", count, fd);

  // Get current file position for block calculation
  off_t currentPos = lseek(fd, 0, SEEK_CUR);
  if (currentPos == -1) {
    return gOriginalRead(fd, buf, count);  // Fall back to regular read
  }

  size_t offset = static_cast<size_t>(currentPos);
  size_t firstBlock, lastBlock;
  mozilla::ComputeBlocks(count, offset, &firstBlock, &lastBlock);
  size_t readSpan = mozilla::GetBlocksAccessSize(firstBlock, lastBlock);
  
  void* encryptedBlocksBuffer = malloc(readSpan);
  if (!encryptedBlocksBuffer) {
    return -1;
  }
  memset(encryptedBlocksBuffer, 0, readSpan);

  // Seek to the beginning of the first block
  off_t blockOffset = firstBlock * mozilla::GetCryptoBlockSize();
  if (lseek(fd, blockOffset, SEEK_SET) == -1) {
    free(encryptedBlocksBuffer);
    return -1;
  }

  // Read encrypted blocks
  ssize_t bytesRead = gOriginalRead(fd, encryptedBlocksBuffer, readSpan);
  if (bytesRead <= 0) {
    free(encryptedBlocksBuffer);
    // Restore original position
    lseek(fd, currentPos, SEEK_SET);
    return bytesRead;
  }

  // Allocate buffer for decrypted payload data
  size_t numBlocks = (lastBlock - firstBlock) + 1;
  size_t blockPayloadSize = mozilla::GetCryptoBlockPayloadSize();
  size_t decryptedBufferSize = numBlocks * blockPayloadSize;
  void* decryptedBlocksBuffer = malloc(decryptedBufferSize);
  if (!decryptedBlocksBuffer) {
    free(encryptedBlocksBuffer);
    lseek(fd, currentPos, SEEK_SET);
    return -1;
  }

  // Decrypt each block
  bool decryptionSuccess = true;
  for (size_t block = 0; block < numBlocks; block++) {
    void* encryptedBlock = (void*)(((char*)encryptedBlocksBuffer) + (block * mozilla::GetCryptoBlockSize()));
    void* decryptedBlock = (void*)(((char*)decryptedBlocksBuffer) + (block * blockPayloadSize));

    size_t decryptedSize = mozilla::AESGCMDecrypt(encryptedBlock, mozilla::GetCryptoBlockSize(), decryptedBlock, blockPayloadSize);
    if (decryptedSize == 0) {
      printf_stderr("CryptoIOInterposer: Decryption failed for block %zu\n", block);
      decryptionSuccess = false;
      break;
    }
  }

  ssize_t result = -1;
  if (decryptionSuccess) {
    // Calculate offset within the decrypted buffer
    size_t offsetInDecryptedBuffer = offset - (firstBlock * blockPayloadSize);
    void* offsetInDecryptedBlocksBuffer = (void*)(((char*)decryptedBlocksBuffer) + offsetInDecryptedBuffer);
    
    // Copy the requested data
    size_t actualReadSize = std::min(count, decryptedBufferSize - offsetInDecryptedBuffer);
    memcpy(buf, offsetInDecryptedBlocksBuffer, actualReadSize);
    
    // Restore file position to after the read data
    lseek(fd, currentPos + actualReadSize, SEEK_SET);
    result = actualReadSize;
  } else {
    // Decryption failed, restore position
    lseek(fd, currentPos, SEEK_SET);
  }

  free(decryptedBlocksBuffer);
  free(encryptedBlocksBuffer);
  return result;
}

// Interposed write function with AES-GCM encryption
static ssize_t InterposedWrite(int fd, const void* buf, size_t count) {
  if (!isFdTracked(fd)) {
    return gOriginalWrite(fd, buf, count);
  }

  printf_stderr("CryptoIOInterposer: Encrypted write %zu bytes to tracked fd %d\n", count, fd);

  // Get current file position for block calculation
  off_t currentPos = lseek(fd, 0, SEEK_CUR);
  if (currentPos == -1) {
    return gOriginalWrite(fd, buf, count);  // Fall back to regular write
  }

  size_t offset = static_cast<size_t>(currentPos);
  size_t firstBlock, lastBlock;
  mozilla::ComputeBlocks(count, offset, &firstBlock, &lastBlock);
  size_t writeSpan = mozilla::GetBlocksAccessSize(firstBlock, lastBlock);
  
  void* encryptedBlocksBuffer = malloc(writeSpan);
  if (!encryptedBlocksBuffer) {
    return -1;
  }
  memset(encryptedBlocksBuffer, 0, writeSpan);

  // Allocate buffer for decrypted payload data
  size_t numBlocks = (lastBlock - firstBlock) + 1;
  size_t blockPayloadSize = mozilla::GetCryptoBlockPayloadSize();
  size_t decryptedBufferSize = numBlocks * blockPayloadSize;
  void* decryptedBlocksBuffer = malloc(decryptedBufferSize);
  if (!decryptedBlocksBuffer) {
    free(encryptedBlocksBuffer);
    return -1;
  }
  memset(decryptedBlocksBuffer, 0, decryptedBufferSize);

  // Seek to the beginning of the first block
  off_t blockOffset = firstBlock * mozilla::GetCryptoBlockSize();
  if (lseek(fd, blockOffset, SEEK_SET) == -1) {
    free(encryptedBlocksBuffer);
    free(decryptedBlocksBuffer);
    return -1;
  }

  // Read and decrypt existing encrypted blocks if they exist
  ssize_t bytesRead = gOriginalRead(fd, encryptedBlocksBuffer, writeSpan);
  if (bytesRead > 0) {
    // Decrypt each existing block
    for (size_t block = 0; block < numBlocks && (block * mozilla::GetCryptoBlockSize()) < static_cast<size_t>(bytesRead); block++) {
      void* encryptedBlock = (void*)(((char*)encryptedBlocksBuffer) + (block * mozilla::GetCryptoBlockSize()));
      void* decryptedBlock = (void*)(((char*)decryptedBlocksBuffer) + (block * blockPayloadSize));

      // Try to decrypt - it's okay if it fails for new/empty blocks
      mozilla::AESGCMDecrypt(encryptedBlock, mozilla::GetCryptoBlockSize(), decryptedBlock, blockPayloadSize);
    }
  }

  // Where new data goes into decrypted buffer
  size_t offsetInDecryptedBuffer = offset - (firstBlock * blockPayloadSize);
  void* offsetInDecryptedBlocksBuffer = (void*)(((char*)decryptedBlocksBuffer) + offsetInDecryptedBuffer);

  // Copy new data into decrypted buffer
  memcpy(offsetInDecryptedBlocksBuffer, buf, count);

  // Encrypt blocks back
  for (size_t block = 0; block < numBlocks; block++) {
    void* decryptedBlock = (void*)(((char*)decryptedBlocksBuffer) + (block * blockPayloadSize));
    void* encryptedBlock = (void*)(((char*)encryptedBlocksBuffer) + (block * mozilla::GetCryptoBlockSize()));

    if (mozilla::AESGCMEncrypt(decryptedBlock, blockPayloadSize, encryptedBlock, mozilla::GetCryptoBlockSize()) == 0) {
      // Encryption failed - this is a serious error
      printf_stderr("CryptoIOInterposer: Encryption failed for block %zu\n", block);
      free(decryptedBlocksBuffer);
      free(encryptedBlocksBuffer);
      lseek(fd, currentPos, SEEK_SET);
      return -1;
    }
  }

  // Seek back to block start for writing
  if (lseek(fd, blockOffset, SEEK_SET) == -1) {
    free(decryptedBlocksBuffer);
    free(encryptedBlocksBuffer);
    return -1;
  }

  // Write encrypted blocks
  ssize_t result = gOriginalWrite(fd, encryptedBlocksBuffer, writeSpan);
  
  // Restore file position to after the written data
  if (result > 0) {
    lseek(fd, currentPos + count, SEEK_SET);
    result = count;  // Return the original request size, not the encrypted size
  } else {
    lseek(fd, currentPos, SEEK_SET);
  }

  free(decryptedBlocksBuffer);
  free(encryptedBlocksBuffer);
  return result;
}

// Interposed pread function with AES-GCM decryption
static ssize_t InterposedPread(int fd, void* buf, size_t count, off_t offset) {
  if (!isFdTracked(fd)) {
    return gOriginalPread(fd, buf, count, offset);
  }

  printf_stderr("CryptoIOInterposer: Encrypted pread %zu bytes from tracked fd %d at offset %lld\n", 
                count, fd, (long long)offset);

  size_t firstBlock, lastBlock;
  mozilla::ComputeBlocks(count, offset, &firstBlock, &lastBlock);
  size_t readSpan = mozilla::GetBlocksAccessSize(firstBlock, lastBlock);
  
  void* encryptedBlocksBuffer = malloc(readSpan);
  if (!encryptedBlocksBuffer) {
    return -1;
  }
  memset(encryptedBlocksBuffer, 0, readSpan);

  // Read encrypted blocks from the calculated block offset
  off_t blockOffset = firstBlock * mozilla::GetCryptoBlockSize();
  ssize_t bytesRead = gOriginalPread(fd, encryptedBlocksBuffer, readSpan, blockOffset);
  if (bytesRead <= 0) {
    free(encryptedBlocksBuffer);
    return bytesRead;
  }

  // Allocate buffer for decrypted payload data
  size_t numBlocks = (lastBlock - firstBlock) + 1;
  size_t blockPayloadSize = mozilla::GetCryptoBlockPayloadSize();
  size_t decryptedBufferSize = numBlocks * blockPayloadSize;
  void* decryptedBlocksBuffer = malloc(decryptedBufferSize);
  if (!decryptedBlocksBuffer) {
    free(encryptedBlocksBuffer);
    return -1;
  }

  // Decrypt each block
  bool decryptionSuccess = true;
  for (size_t block = 0; block < numBlocks; block++) {
    void* encryptedBlock = (void*)(((char*)encryptedBlocksBuffer) + (block * mozilla::GetCryptoBlockSize()));
    void* decryptedBlock = (void*)(((char*)decryptedBlocksBuffer) + (block * blockPayloadSize));

    size_t decryptedSize = mozilla::AESGCMDecrypt(encryptedBlock, mozilla::GetCryptoBlockSize(), decryptedBlock, blockPayloadSize);
    if (decryptedSize == 0) {
      printf_stderr("CryptoIOInterposer: Pread decryption failed for block %zu\n", block);
      decryptionSuccess = false;
      break;
    }
  }

  ssize_t result = -1;
  if (decryptionSuccess) {
    // Calculate offset within the decrypted buffer
    size_t offsetInDecryptedBuffer = offset - (firstBlock * blockPayloadSize);
    void* offsetInDecryptedBlocksBuffer = (void*)(((char*)decryptedBlocksBuffer) + offsetInDecryptedBuffer);
    
    // Copy the requested data
    size_t actualReadSize = std::min(count, decryptedBufferSize - offsetInDecryptedBuffer);
    memcpy(buf, offsetInDecryptedBlocksBuffer, actualReadSize);
    result = actualReadSize;
  }

  free(decryptedBlocksBuffer);
  free(encryptedBlocksBuffer);
  return result;
}

// Interposed pwrite function with AES-GCM encryption
static ssize_t InterposedPwrite(int fd, const void* buf, size_t count, off_t offset) {
  if (!isFdTracked(fd)) {
    return gOriginalPwrite(fd, buf, count, offset);
  }

  printf_stderr("CryptoIOInterposer: Encrypted pwrite %zu bytes to tracked fd %d at offset %lld\n", 
                count, fd, (long long)offset);

  size_t firstBlock, lastBlock;
  mozilla::ComputeBlocks(count, offset, &firstBlock, &lastBlock);
  size_t writeSpan = mozilla::GetBlocksAccessSize(firstBlock, lastBlock);
  
  void* encryptedBlocksBuffer = malloc(writeSpan);
  if (!encryptedBlocksBuffer) {
    return -1;
  }
  memset(encryptedBlocksBuffer, 0, writeSpan);

  // Allocate buffer for decrypted payload data
  size_t numBlocks = (lastBlock - firstBlock) + 1;
  size_t blockPayloadSize = mozilla::GetCryptoBlockPayloadSize();
  size_t decryptedBufferSize = numBlocks * blockPayloadSize;
  void* decryptedBlocksBuffer = malloc(decryptedBufferSize);
  if (!decryptedBlocksBuffer) {
    free(encryptedBlocksBuffer);
    return -1;
  }
  memset(decryptedBlocksBuffer, 0, decryptedBufferSize);

  // Read and decrypt existing encrypted blocks if they exist
  off_t blockOffset = firstBlock * mozilla::GetCryptoBlockSize();
  ssize_t bytesRead = gOriginalPread(fd, encryptedBlocksBuffer, writeSpan, blockOffset);
  if (bytesRead > 0) {
    // Decrypt each existing block
    for (size_t block = 0; block < numBlocks && (block * mozilla::GetCryptoBlockSize()) < static_cast<size_t>(bytesRead); block++) {
      void* encryptedBlock = (void*)(((char*)encryptedBlocksBuffer) + (block * mozilla::GetCryptoBlockSize()));
      void* decryptedBlock = (void*)(((char*)decryptedBlocksBuffer) + (block * blockPayloadSize));

      // Try to decrypt - it's okay if it fails for new/empty blocks
      mozilla::AESGCMDecrypt(encryptedBlock, mozilla::GetCryptoBlockSize(), decryptedBlock, blockPayloadSize);
    }
  }

  // Where new data goes into decrypted buffer
  size_t offsetInDecryptedBuffer = offset - (firstBlock * blockPayloadSize);
  void* offsetInDecryptedBlocksBuffer = (void*)(((char*)decryptedBlocksBuffer) + offsetInDecryptedBuffer);

  // Copy new data into decrypted buffer
  memcpy(offsetInDecryptedBlocksBuffer, buf, count);

  // Encrypt blocks back
  for (size_t block = 0; block < numBlocks; block++) {
    void* decryptedBlock = (void*)(((char*)decryptedBlocksBuffer) + (block * blockPayloadSize));
    void* encryptedBlock = (void*)(((char*)encryptedBlocksBuffer) + (block * mozilla::GetCryptoBlockSize()));

    if (mozilla::AESGCMEncrypt(decryptedBlock, blockPayloadSize, encryptedBlock, mozilla::GetCryptoBlockSize()) == 0) {
      // Encryption failed - this is a serious error
      printf_stderr("CryptoIOInterposer: Pwrite encryption failed for block %zu\n", block);
      free(decryptedBlocksBuffer);
      free(encryptedBlocksBuffer);
      return -1;
    }
  }

  // Write encrypted blocks
  ssize_t result = gOriginalPwrite(fd, encryptedBlocksBuffer, writeSpan, blockOffset);
  
  if (result > 0) {
    result = count;  // Return the original request size, not the encrypted size
  }

  free(decryptedBlocksBuffer);
  free(encryptedBlocksBuffer);
  return result;
}

#ifndef __aarch64__
// Structure to hold function interception data (x64 only)
struct FuncData {
  const char* Name;
  void* Wrapper;
  void* Buffer;
};

// Define function data for system calls we want to intercept (x64 only)
FuncData open_data = {"open", (void*)InterposedOpen, nullptr};
FuncData close_data = {"close", (void*)InterposedClose, nullptr};
FuncData read_data = {"read", (void*)InterposedRead, nullptr};
FuncData write_data = {"write", (void*)InterposedWrite, nullptr};
FuncData pread_data = {"pread", (void*)InterposedPread, nullptr};
FuncData pwrite_data = {"pwrite", (void*)InterposedPwrite, nullptr};

FuncData* Functions[] = {
  &open_data,
  &close_data, 
  &read_data,
  &write_data,
  &pread_data,
  &pwrite_data
};

const int NumFunctions = sizeof(Functions) / sizeof(Functions[0]);
#endif // !__aarch64__

#ifdef __aarch64__
/*************************** ARM64 Interposition ***************************/

// ARM64: Use macOS built-in interposition instead of mach_override
// This automatically replaces system calls when our library is loaded

// Original function pointers for ARM64 (we get these via dlsym)
static open_t gSystemOpen = nullptr;
static close_t gSystemClose = nullptr;
static read_t gSystemRead = nullptr;
static write_t gSystemWrite = nullptr;
static pread_t gSystemPread = nullptr;
static pwrite_t gSystemPwrite = nullptr;

// ARM64 interposed functions (these replace the system calls)
extern "C" {

int interposed_open(const char* pathname, int flags, ...) {
  mode_t mode = 0;
  if (flags & O_CREAT) {
    va_list args;
    va_start(args, flags);
    mode = (mode_t)va_arg(args, int);
    va_end(args);
  }
  
  return InterposedOpen(pathname, flags, mode);
}

int interposed_close(int fd) {
  return InterposedClose(fd);
}

ssize_t interposed_read(int fd, void* buf, size_t count) {
  return InterposedRead(fd, buf, count);
}

ssize_t interposed_write(int fd, const void* buf, size_t count) {
  return InterposedWrite(fd, buf, count);
}

ssize_t interposed_pread(int fd, void* buf, size_t count, off_t offset) {
  return InterposedPread(fd, buf, count, offset);
}

ssize_t interposed_pwrite(int fd, const void* buf, size_t count, off_t offset) {
  return InterposedPwrite(fd, buf, count, offset);
}

} // extern "C"

// Interposition structures for ARM64 - these tell dyld to replace system calls
struct interpose_s {
  void* new_func;
  void* orig_func;
};

#define INTERPOSE_FUNCTION(NEW_FUNC, ORIG_FUNC) \
  __attribute__((used)) static const struct interpose_s _interpose_##ORIG_FUNC \
  __attribute__((section("__DATA,__interpose"))) = \
  { (void*)NEW_FUNC, (void*)ORIG_FUNC }

INTERPOSE_FUNCTION(interposed_open, open);
INTERPOSE_FUNCTION(interposed_close, close);
INTERPOSE_FUNCTION(interposed_read, read);
INTERPOSE_FUNCTION(interposed_write, write);
INTERPOSE_FUNCTION(interposed_pread, pread);
INTERPOSE_FUNCTION(interposed_pwrite, pwrite);

#endif // __aarch64__

}  // namespace

/******************************** IO Cryptoing ********************************/

namespace mozilla {

void InitCryptoIOInterposer() {
  // Don't crypto twice... as this function may only be invoked on the main
  // thread when no other threads are running, it safe to allow multiple calls
  // to InitCryptoIOInterposer() without complaining (ie. failing assertions).
  
  printf_stderr("CryptoIOInterposer: InitCryptoIOInterposer() called, sIOCryptoed = %s\n", 
                sIOCryptoed ? "true" : "false");
                
  if (sIOCryptoed) {
    printf_stderr("CryptoIOInterposer: Already initialized, skipping\n");
    return;
  }

  // Initialize AES key for encryption (NSS should already be initialized)
  if (!mozilla::InitializeAESKey()) {
    printf_stderr("CryptoIOInterposer: Failed to initialize AES key, crypto interposing disabled\n");
    // If AES initialization fails, don't enable crypto interposing
    return;
  }
  
  sIOCryptoed = true;

  printf_stderr("CryptoIOInterposer: Initializing macOS crypto I/O interposer\n");
  printf_stderr("CryptoIOInterposer: Architecture check - ARM64 build = %s\n", 
#ifdef __aarch64__
                "YES"
#else
                "NO"
#endif
                );

#ifdef __aarch64__
  // ARM64: Use built-in interposition - get original function pointers
  printf_stderr("CryptoIOInterposer: ARM64 - Setting up interposition (automatic)\n");
  
  // Get original function pointers for ARM64 interposed functions to call
  gSystemOpen = (open_t)dlsym(RTLD_NEXT, "open");
  gSystemClose = (close_t)dlsym(RTLD_NEXT, "close");
  gSystemRead = (read_t)dlsym(RTLD_NEXT, "read");
  gSystemWrite = (write_t)dlsym(RTLD_NEXT, "write");
  gSystemPread = (pread_t)dlsym(RTLD_NEXT, "pread");
  gSystemPwrite = (pwrite_t)dlsym(RTLD_NEXT, "pwrite");
  
  // Store these in the global pointers that our InterposedXXX functions use
  gOriginalOpen = gSystemOpen;
  gOriginalClose = gSystemClose;
  gOriginalRead = gSystemRead;
  gOriginalWrite = gSystemWrite;
  gOriginalPread = gSystemPread;
  gOriginalPwrite = gSystemPwrite;
  
  printf_stderr("CryptoIOInterposer: ARM64 - Interposition ready (functions will be hooked automatically)\n");
  
#else
  // x64: Use mach_override for manual hooking
  printf_stderr("CryptoIOInterposer: x64 - Setting up mach_override hooks\n");
  
  // Set up function pointers and install hooks
  for (int i = 0; i < NumFunctions; ++i) {
    FuncData* d = Functions[i];
    
    // Get the original function pointer
    d->Buffer = dlsym(RTLD_DEFAULT, d->Name);
    if (!d->Buffer) {
      printf_stderr("CryptoIOInterposer: Warning - could not find function %s\n", d->Name);
      continue;
    }

    // Install the override using mach_override  
    mach_error_t result = mach_override_ptr(d->Buffer, d->Wrapper, &d->Buffer);
    if (result != err_none) {
      printf_stderr("CryptoIOInterposer: Warning - failed to override %s (error: %d)\n", 
                    d->Name, result);
      continue;
    }
    printf_stderr("CryptoIOInterposer: Successfully hooked %s\n", d->Name);
  }
  
  // Store original function pointers for our wrappers (x64 only, already done in ARM64 section above)
  gOriginalOpen = (open_t)open_data.Buffer;
  gOriginalClose = (close_t)close_data.Buffer; 
  gOriginalRead = (read_t)read_data.Buffer;
  gOriginalWrite = (write_t)write_data.Buffer;
  gOriginalPread = (pread_t)pread_data.Buffer;
  gOriginalPwrite = (pwrite_t)pwrite_data.Buffer;
#endif

  printf_stderr("CryptoIOInterposer: macOS crypto I/O interposer initialized\n");
}

void ClearCryptoIOInterposer() {
  if (sIOCryptoed) {
    // Clean up AES key using shared NSS function
    mozilla::CleanupAESKey();

    sIOCryptoed = false;
    fdHandlesOfInterest.clear();
    printf_stderr("CryptoIOInterposer: macOS crypto I/O interposer cleared\n");
    
    // Note: We don't restore original functions here as mach_override doesn't
    // provide an easy way to undo overrides. This is consistent with the
    // Windows implementation which also doesn't clean up properly.
  }
}

} // namespace mozilla

#endif // XP_MACOSX
