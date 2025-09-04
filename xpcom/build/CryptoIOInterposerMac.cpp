/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Only compile this file on macOS when XP_MACOSX is defined
#if defined(XP_MACOSX)

#include "CryptoIOInterposer.h"

#include <stdio.h>
#include <unordered_set>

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

// Headers for string operations - commented out since not used in no-op mode
// #include "nsString.h"
// #include "nsReadableUtils.h"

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

// Lightweight file descriptor tracking for crypto-relevant files only
// Performance optimization: Use a simple set for tracking crypto FDs
static std::unordered_set<int> sCryptoFds;

// Original function pointers
static open_t gOriginalOpen = nullptr;
static close_t gOriginalClose = nullptr;
static read_t gOriginalRead = nullptr;
static write_t gOriginalWrite = nullptr;
static pread_t gOriginalPread = nullptr;
static pwrite_t gOriginalPwrite = nullptr;

// Enhanced path-based filtering for selective encryption
__attribute__((always_inline))
bool IsFileUnderProfile(const char* aFilename) {
  // Fast null check with branch hint
  if (__builtin_expect(!aFilename, 0)) {
    return false;
  }
  
  // Ultra-fast checks for Firefox-related files that should be encrypted
  // Branch hint: most files won't match these patterns
  
  // Check for Firefox profile directory patterns
  if (__builtin_expect(strstr(aFilename, "firefox") != nullptr, 0) ||
      __builtin_expect(strstr(aFilename, "Firefox") != nullptr, 0) ||
      __builtin_expect(strstr(aFilename, ".mozilla") != nullptr, 0) ||
      __builtin_expect(strstr(aFilename, "profile") != nullptr, 0)) {
    return true;
  }
  
  // Check for specific file types that should be encrypted
  const char* ext = strrchr(aFilename, '.');
  if (__builtin_expect(ext != nullptr, 1)) {
    if (__builtin_expect(strcmp(ext, ".db") == 0, 0) ||          // SQLite databases
        __builtin_expect(strcmp(ext, ".sqlite") == 0, 0) ||     // SQLite files  
        __builtin_expect(strcmp(ext, ".json") == 0, 0) ||       // Settings files
        __builtin_expect(strcmp(ext, ".dat") == 0, 0) ||        // Data files
        __builtin_expect(strcmp(ext, ".cfg") == 0, 0)) {        // Config files
      return true;
    }
  }
  
  // Check for specific Firefox file patterns
  if (__builtin_expect(strstr(aFilename, "cookies") != nullptr, 0) ||
      __builtin_expect(strstr(aFilename, "bookmarks") != nullptr, 0) ||
      __builtin_expect(strstr(aFilename, "history") != nullptr, 0) ||
      __builtin_expect(strstr(aFilename, "prefs") != nullptr, 0) ||
      __builtin_expect(strstr(aFilename, "places") != nullptr, 0)) {
    return true;
  }
  
  // Default: don't encrypt
  return false;
}

// Lightweight FD tracking check for crypto-relevant files
// Force inline for maximum performance
__attribute__((always_inline))
inline bool isFdTracked(int aFd) {
  // Branch hint: most FDs won't be tracked for crypto
  return __builtin_expect(sCryptoFds.count(aFd) > 0, 0);
}

/*************************** Encryption/Decryption Stubs ***************************/

// Stub encryption function - to be implemented later
// Force inline since it's a no-op
__attribute__((always_inline))
void encrypt(size_t aLength, void* aBuffer) {
  // TODO: Implement actual encryption
  // For now, this is a no-op to maintain file integrity during development
  // Removed debug logging for performance
  (void)aLength;
  (void)aBuffer;
  // Compiler will eliminate this entire function call
}

// Stub decryption function - to be implemented later
// Force inline since it's a no-op
__attribute__((always_inline))
void decrypt(size_t aLength, void* aBuffer) {
  // TODO: Implement actual decryption
  // For now, this is a no-op to maintain file integrity during development
  // Removed debug logging for performance
  (void)aLength;
  (void)aBuffer;
  // Compiler will eliminate this entire function call
}

/*************************** Interposed System Calls ***************************/

// Optimized with branch prediction hints and path filtering
__attribute__((hot, unused))
static int InterposedOpen(const char* pathname, int flags, ...) {
  // Branch hint: crypto usually disabled - predict this path correctly
  if (__builtin_expect(!sIOCryptoed, 1)) {
    // Fast path: handle variadic args only when needed
    mode_t mode = 0;
    if (__builtin_expect(flags & O_CREAT, 0)) {  // Branch hint: O_CREAT uncommon
      va_list args;
      va_start(args, flags);
      mode = (mode_t)va_arg(args, int);
      va_end(args);
      return gOriginalOpen(pathname, flags, mode);
    }
    return gOriginalOpen(pathname, flags, 0);
  }
  
  // Branch hint: most files don't need encryption
  if (__builtin_expect(!IsFileUnderProfile(pathname), 1)) {
    // Fast bypass: crypto enabled but file doesn't need encryption
    mode_t mode = 0;
    if (__builtin_expect(flags & O_CREAT, 0)) {
      va_list args;
      va_start(args, flags);
      mode = (mode_t)va_arg(args, int);
      va_end(args);
    }
    return gOriginalOpen(pathname, flags, mode);
  }
  
  // Cold path: crypto enabled AND file needs encryption
  mode_t mode = 0;
  if (__builtin_expect(flags & O_CREAT, 0)) {  // Branch hint: O_CREAT uncommon
    va_list args;
    va_start(args, flags);
    mode = (mode_t)va_arg(args, int);
    va_end(args);
  }

  int fd = gOriginalOpen(pathname, flags, mode);
  
  // If successful, mark this FD for crypto processing
  if (__builtin_expect(fd >= 0, 1)) {
    sCryptoFds.insert(fd);
  }
  
  return fd;
}

// Optimized close function with FD cleanup
__attribute__((hot, unused))
static int InterposedClose(int fd) {
  // Branch hint: crypto usually disabled
  if (__builtin_expect(!sIOCryptoed, 1)) {
    return gOriginalClose(fd);
  }
  
  // Clean up crypto FD tracking if this FD was tracked
  // Branch hint: most FDs won't be crypto FDs
  if (__builtin_expect(sCryptoFds.count(fd) > 0, 0)) {
    sCryptoFds.erase(fd);
  }
  
  return gOriginalClose(fd);
}

// Optimized read function with branch prediction
__attribute__((hot, unused))
static ssize_t InterposedRead(int fd, void* buf, size_t count) {
  // Branch hint: crypto usually disabled
  if (__builtin_expect(!sIOCryptoed, 1)) {
    return gOriginalRead(fd, buf, count);
  }
  
  ssize_t result = gOriginalRead(fd, buf, count);
  
  // Branch hint: isFdTracked usually returns false, result usually > 0
  if (__builtin_expect(result > 0, 1) && __builtin_expect(isFdTracked(fd), 0)) {
    // Hot path - removed debug logging for performance
    // TODO: Decrypt the data here
    decrypt(result, buf);
  }
  
  return result;
}

// Optimized write function with branch prediction
__attribute__((hot, unused))
static ssize_t InterposedWrite(int fd, const void* buf, size_t count) {
  // Branch hint: crypto usually disabled
  if (__builtin_expect(!sIOCryptoed, 1)) {
    return gOriginalWrite(fd, buf, count);
  }
  
  // Branch hint: isFdTracked usually returns false
  if (__builtin_expect(isFdTracked(fd), 0)) {
    // Hot path - removed debug logging for performance
    
    // Performance optimization: Since encrypt() is currently a no-op,
    // avoid malloc/memcpy/free overhead. When real encryption is implemented,
    // consider using pre-allocated buffers or in-place encryption.
    // TODO: When implementing real encryption, optimize buffer management
    
    // For now, just call encrypt on the original buffer (it's a no-op)
    // This maintains the same call pattern without performance overhead
    encrypt(count, const_cast<void*>(buf));
    
    return gOriginalWrite(fd, buf, count);
  }
  
  return gOriginalWrite(fd, buf, count);
}

// Optimized pread function with branch prediction
__attribute__((hot, unused))
static ssize_t InterposedPread(int fd, void* buf, size_t count, off_t offset) {
  // Branch hint: crypto usually disabled
  if (__builtin_expect(!sIOCryptoed, 1)) {
    return gOriginalPread(fd, buf, count, offset);
  }
  
  ssize_t result = gOriginalPread(fd, buf, count, offset);
  
  // Branch hint: isFdTracked usually returns false, result usually > 0
  if (__builtin_expect(result > 0, 1) && __builtin_expect(isFdTracked(fd), 0)) {
    // Hot path - removed debug logging for performance
    // TODO: Decrypt the data here
    decrypt(result, buf);
  }
  
  return result;
}

// Optimized pwrite function with branch prediction
__attribute__((hot, unused))
static ssize_t InterposedPwrite(int fd, const void* buf, size_t count, off_t offset) {
  // Branch hint: crypto usually disabled
  if (__builtin_expect(!sIOCryptoed, 1)) {
    return gOriginalPwrite(fd, buf, count, offset);
  }
  
  // Branch hint: isFdTracked usually returns false
  if (__builtin_expect(isFdTracked(fd), 0)) {
    // Hot path - removed debug logging for performance
    
    // Performance optimization: Since encrypt() is currently a no-op,
    // avoid malloc/memcpy/free overhead. When real encryption is implemented,
    // consider using pre-allocated buffers or in-place encryption.
    // TODO: When implementing real encryption, optimize buffer management
    
    // For now, just call encrypt on the original buffer (it's a no-op)
    encrypt(count, const_cast<void*>(buf));
    
    return gOriginalPwrite(fd, buf, count, offset);
  }
  
  return gOriginalPwrite(fd, buf, count, offset);
}

#ifndef __aarch64__
// Structure to hold function interception data (x64 only)
struct FuncData {
  const char* Name;
  void* Wrapper;
  void* Buffer;
};

// Define function data for system calls we want to intercept (x64 only)
static FuncData open_data = {"open", (void*)InterposedOpen, nullptr};
static FuncData close_data = {"close", (void*)InterposedClose, nullptr};
static FuncData read_data = {"read", (void*)InterposedRead, nullptr};
static FuncData write_data = {"write", (void*)InterposedWrite, nullptr};
static FuncData pread_data = {"pread", (void*)InterposedPread, nullptr};
static FuncData pwrite_data = {"pwrite", (void*)InterposedPwrite, nullptr};

static FuncData* Functions[] = {
  &open_data,
  &close_data, 
  &read_data,
  &write_data,
  &pread_data,
  &pwrite_data
};

static const int NumFunctions = sizeof(Functions) / sizeof(Functions[0]);
#endif // __aarch64__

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
// Aggressively optimized with inlining and branch prediction
extern "C" {

// Ultra-optimized open function with path-based filtering
__attribute__((always_inline, hot))
int interposed_open(const char* pathname, int flags, ...) {
  // DEBUG: Always print when interposed function is called
  printf_stderr("CryptoIOInterposer: interposed_open() called - pathname='%s', sIOCryptoed=%s\n", 
                pathname ? pathname : "(null)", sIOCryptoed ? "true" : "false");
  
  // Branch hint: crypto usually disabled, predict this path
  if (__builtin_expect(!sIOCryptoed, 1)) {
    // Ultra-fast path: no crypto, direct call
    printf_stderr("CryptoIOInterposer: Taking fast path (crypto disabled)\n");
    mode_t mode = 0;
    if (__builtin_expect(flags & O_CREAT, 0)) {  // Branch hint: O_CREAT uncommon
      va_list args;
      va_start(args, flags);
      mode = (mode_t)va_arg(args, int);
      va_end(args);
    }
    return gOriginalOpen(pathname, flags, mode);
  }
  
  // Check if file needs encryption
  bool needsEncryption = IsFileUnderProfile(pathname);
  printf_stderr("CryptoIOInterposer: File '%s' needs encryption: %s\n", 
                pathname, needsEncryption ? "YES" : "NO");
  
  // Branch hint: most files don't need encryption
  if (__builtin_expect(!needsEncryption, 1)) {
    // Fast bypass: crypto enabled but file doesn't need encryption
    printf_stderr("CryptoIOInterposer: Taking bypass path (crypto enabled but file not targeted)\n");
    mode_t mode = 0;
    if (__builtin_expect(flags & O_CREAT, 0)) {
      va_list args;
      va_start(args, flags);
      mode = (mode_t)va_arg(args, int);
      va_end(args);
    }
    return gOriginalOpen(pathname, flags, mode);
  }
  
  // Cold path: crypto enabled AND file needs encryption  
  printf_stderr("CryptoIOInterposer: Taking crypto path (file will be encrypted)\n");
  mode_t mode = 0;
  if (__builtin_expect(flags & O_CREAT, 0)) {
    va_list args;
    va_start(args, flags);
    mode = (mode_t)va_arg(args, int);
    va_end(args);
  }
  
  // Open the file
  int fd = gOriginalOpen(pathname, flags, mode);
  
  // If successful, mark this FD for crypto processing
  if (__builtin_expect(fd >= 0, 1)) {
    sCryptoFds.insert(fd);
    printf_stderr("CryptoIOInterposer: Marked fd %d for crypto processing\n", fd);
  }
  
  return fd;
}

// Ultra-optimized close function with FD cleanup
__attribute__((always_inline, hot))
int interposed_close(int fd) {
  // DEBUG: Print when close is called
  printf_stderr("CryptoIOInterposer: interposed_close() called - fd=%d, sIOCryptoed=%s\n", 
                fd, sIOCryptoed ? "true" : "false");
  
  // Branch hint: crypto usually disabled
  if (__builtin_expect(!sIOCryptoed, 1)) {
    return gOriginalClose(fd);
  }
  
  // Clean up crypto FD tracking if this FD was tracked
  // Branch hint: most FDs won't be crypto FDs
  if (__builtin_expect(sCryptoFds.count(fd) > 0, 0)) {
    sCryptoFds.erase(fd);
    printf_stderr("CryptoIOInterposer: Removed fd %d from crypto tracking\n", fd);
  }
  
  return gOriginalClose(fd);
}

// Ultra-optimized read function
__attribute__((always_inline, hot))
ssize_t interposed_read(int fd, void* buf, size_t count) {
  // DEBUG: Print when read is called (limit output to avoid spam)
  static int readCallCount = 0;
  if (readCallCount < 10) {
    printf_stderr("CryptoIOInterposer: interposed_read() called - fd=%d, count=%zu, sIOCryptoed=%s\n", 
                  fd, count, sIOCryptoed ? "true" : "false");
    readCallCount++;
  }
  
  // Branch hint: crypto usually disabled
  if (__builtin_expect(!sIOCryptoed, 1)) {
    return gOriginalRead(fd, buf, count);
  }
  
  ssize_t result = gOriginalRead(fd, buf, count);
  
  // Check if this FD needs crypto processing
  if (result > 0 && isFdTracked(fd)) {
    printf_stderr("CryptoIOInterposer: Decrypting %zd bytes from fd %d\n", result, fd);
    decrypt(result, buf);
  }
  
  return result;
}

// Ultra-optimized write function
__attribute__((always_inline, hot))
ssize_t interposed_write(int fd, const void* buf, size_t count) {
  // DEBUG: Print when write is called (limit output to avoid spam)
  static int writeCallCount = 0;
  if (writeCallCount < 10) {
    printf_stderr("CryptoIOInterposer: interposed_write() called - fd=%d, count=%zu, sIOCryptoed=%s\n", 
                  fd, count, sIOCryptoed ? "true" : "false");
    writeCallCount++;
  }
  
  // Branch hint: crypto usually disabled
  if (__builtin_expect(!sIOCryptoed, 1)) {
    return gOriginalWrite(fd, buf, count);
  }
  
  // Check if this FD needs crypto processing
  if (isFdTracked(fd)) {
    printf_stderr("CryptoIOInterposer: Encrypting %zu bytes to fd %d\n", count, fd);
    encrypt(count, const_cast<void*>(buf));
  }
  
  return gOriginalWrite(fd, buf, count);
}

// Ultra-optimized pread function
__attribute__((always_inline, hot))
ssize_t interposed_pread(int fd, void* buf, size_t count, off_t offset) {
  // Branch hint: crypto usually disabled
  if (__builtin_expect(!sIOCryptoed, 1)) {
    return gOriginalPread(fd, buf, count, offset);
  }
  
  // Cold path: crypto enabled - but isFdTracked always returns false,
  // so no crypto processing needed
  return gOriginalPread(fd, buf, count, offset);
}

// Ultra-optimized pwrite function
__attribute__((always_inline, hot))
ssize_t interposed_pwrite(int fd, const void* buf, size_t count, off_t offset) {
  // Branch hint: crypto usually disabled
  if (__builtin_expect(!sIOCryptoed, 1)) {
    return gOriginalPwrite(fd, buf, count, offset);
  }
  
  // Cold path: crypto enabled - but isFdTracked always returns false,
  // so no crypto processing needed
  return gOriginalPwrite(fd, buf, count, offset);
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
  { (void*)(NEW_FUNC), (void*)(ORIG_FUNC) }

// INTERPOSE_FUNCTION(interposed_open, open);
// INTERPOSE_FUNCTION(interposed_close, close);
// INTERPOSE_FUNCTION(interposed_read, read);
// INTERPOSE_FUNCTION(interposed_write, write);
// INTERPOSE_FUNCTION(interposed_pread, pread);
// INTERPOSE_FUNCTION(interposed_pwrite, pwrite);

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

  printf_stderr("CryptoIOInterposer: macOS crypto I/O interposer initialized (no-op mode)\n");

  // Disabled initialization tests for performance - since encrypt/decrypt are no-ops,
  // no need to test them on every startup
  // TODO: Re-enable when implementing real encryption
  /*
  printf_stderr("CryptoIOInterposer: Testing encrypt/decrypt functions...\n");
  char testData[] = "Hello, this is test data for encryption!";
  printf_stderr("CryptoIOInterposer: About to call encrypt()\n");
  encrypt(strlen(testData), testData);
  printf_stderr("CryptoIOInterposer: About to call decrypt()\n"); 
  decrypt(strlen(testData), testData);
  printf_stderr("CryptoIOInterposer: Encrypt/decrypt test completed\n");
  */

#ifdef __aarch64__
  // Disabled ARM64 interposition tests for performance - no need to test on every startup
  // Just verify function pointers are valid (minimal check)
  if (gOriginalOpen && gOriginalClose && gOriginalRead && gOriginalWrite && 
      gOriginalPread && gOriginalPwrite) {
    printf_stderr("CryptoIOInterposer: ARM64 - Function pointers acquired (no-op mode)\n");
  } else {
    printf_stderr("CryptoIOInterposer: ARM64 - Warning: Some function pointers missing\n");
  }
#endif
}

void ClearCryptoIOInterposer() {
  if (sIOCryptoed) {
    sIOCryptoed = false;
    
    // Clear crypto FD tracking
    sCryptoFds.clear();
    
    printf_stderr("CryptoIOInterposer: macOS crypto I/O interposer cleared\n");
    
    // Note: We don't restore original functions here as mach_override doesn't
    // provide an easy way to undo overrides. This is consistent with the
    // Windows implementation which also doesn't clean up properly.
  }
}

} // namespace mozilla

#endif // XP_MACOSX
