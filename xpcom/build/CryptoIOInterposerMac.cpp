/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Only compile this file on macOS when XP_MACOSX is defined
#if defined(XP_MACOSX)

#include "CryptoIOInterposer.h"

#include <algorithm>
#include <stdio.h>
#include <vector>
#include <unordered_map>
#include <cmath>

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

namespace {

// Keep track of cryptoed state. Notice that there is no reason to lock access
// to this variable as it's only changed in InitCryptoIOInterposer and
// ClearCryptoIOInterposer which may only be called on the main-thread when no
// other threads are running.
static bool sIOCryptoed = false;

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

// Block size for encryption (same as Windows implementation)
static const size_t BLOCK_SIZE = 16;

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

/*************************** Encryption/Decryption Stubs ***************************/

// Stub encryption function - to be implemented later
void encrypt(size_t aLength, void* aBuffer) {
  // TODO: Implement actual encryption
  // For now, this is a no-op to maintain file integrity during development
  printf_stderr("CryptoIOInterposer: ENCRYPT called with %zu bytes at %p\n", aLength, aBuffer);
  (void)aLength;
  (void)aBuffer;
}

// Stub decryption function - to be implemented later  
void decrypt(size_t aLength, void* aBuffer) {
  // TODO: Implement actual decryption
  // For now, this is a no-op to maintain file integrity during development
  printf_stderr("CryptoIOInterposer: DECRYPT called with %zu bytes at %p\n", aLength, aBuffer);
  (void)aLength;
  (void)aBuffer;
}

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

// Interposed read function  
static ssize_t InterposedRead(int fd, void* buf, size_t count) {
  ssize_t result = gOriginalRead(fd, buf, count);
  
  if (result > 0 && isFdTracked(fd)) {
    printf_stderr("CryptoIOInterposer: Read %zd bytes from tracked fd %d\n", result, fd);
    // TODO: Decrypt the data here
    decrypt(result, buf);
  }
  
  return result;
}

// Interposed write function
static ssize_t InterposedWrite(int fd, const void* buf, size_t count) {
  if (isFdTracked(fd)) {
    printf_stderr("CryptoIOInterposer: Writing %zu bytes to tracked fd %d\n", count, fd);
    
    // Create a copy of the buffer for encryption
    void* encryptedBuf = malloc(count);
    if (!encryptedBuf) {
      return -1; // Out of memory
    }
    
    memcpy(encryptedBuf, buf, count);
    // TODO: Encrypt the data here
    encrypt(count, encryptedBuf);
    
    ssize_t result = gOriginalWrite(fd, encryptedBuf, count);
    free(encryptedBuf);
    return result;
  }
  
  return gOriginalWrite(fd, buf, count);
}

// Interposed pread function
static ssize_t InterposedPread(int fd, void* buf, size_t count, off_t offset) {
  ssize_t result = gOriginalPread(fd, buf, count, offset);
  
  if (result > 0 && isFdTracked(fd)) {
    printf_stderr("CryptoIOInterposer: Pread %zd bytes from tracked fd %d at offset %lld\n", 
                  result, fd, (long long)offset);
    // TODO: Decrypt the data here
    decrypt(result, buf);
  }
  
  return result;
}

// Interposed pwrite function
static ssize_t InterposedPwrite(int fd, const void* buf, size_t count, off_t offset) {
  if (isFdTracked(fd)) {
    printf_stderr("CryptoIOInterposer: Pwriting %zu bytes to tracked fd %d at offset %lld\n", 
                  count, fd, (long long)offset);
    
    // Create a copy of the buffer for encryption
    void* encryptedBuf = malloc(count);
    if (!encryptedBuf) {
      return -1; // Out of memory
    }
    
    memcpy(encryptedBuf, buf, count);
    // TODO: Encrypt the data here  
    encrypt(count, encryptedBuf);
    
    ssize_t result = gOriginalPwrite(fd, encryptedBuf, count, offset);
    free(encryptedBuf);
    return result;
  }
  
  return gOriginalPwrite(fd, buf, count, offset);
}

// Structure to hold function interception data
struct FuncData {
  const char* Name;
  void* Wrapper;
  void* Buffer;
};

// Define function data for system calls we want to intercept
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

  // Test the encrypt/decrypt functions regardless of architecture (for demonstration)
  printf_stderr("CryptoIOInterposer: Testing encrypt/decrypt functions...\n");
  char testData[] = "Hello, this is test data for encryption!";
  printf_stderr("CryptoIOInterposer: About to call encrypt()\n");
  encrypt(strlen(testData), testData);
  printf_stderr("CryptoIOInterposer: About to call decrypt()\n"); 
  decrypt(strlen(testData), testData);
  printf_stderr("CryptoIOInterposer: Encrypt/decrypt test completed\n");

#ifdef __aarch64__
  // ARM64-specific test: Test the interposition mechanism
  printf_stderr("CryptoIOInterposer: Running ARM64 interposition test...\n");
  
  // Simulate tracking a fake file descriptor
  nsString testFileName;
  testFileName.AssignLiteral("test-file.db");
  fdHandlesOfInterest[999] = testFileName;
  printf_stderr("CryptoIOInterposer: Simulated tracking fd 999 for test-file.db\n");
  
  // Test that we have valid function pointers
  if (gOriginalOpen && gOriginalClose && gOriginalRead && gOriginalWrite && 
      gOriginalPread && gOriginalPwrite) {
    printf_stderr("CryptoIOInterposer: ARM64 - All system function pointers acquired successfully\n");
    printf_stderr("CryptoIOInterposer: ARM64 - Interposition is active and ready to intercept I/O\n");
  } else {
    printf_stderr("CryptoIOInterposer: ARM64 - Warning: Some function pointers missing\n");
  }
  
  // Clean up test data
  fdHandlesOfInterest.erase(999);
  printf_stderr("CryptoIOInterposer: ARM64 interposition test completed\n");
#endif
}

void ClearCryptoIOInterposer() {
  if (sIOCryptoed) {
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
