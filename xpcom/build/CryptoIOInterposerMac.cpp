/* -*- Mode: C++; tab-width: 8; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/* vim: set ts=8 sts=2 et sw=2 tw=80: */
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// Only compile this file on macOS when XP_MACOSX is defined
#if defined(XP_MACOSX)

#include "CryptoIOInterposer.h"
#include "mozilla/Assertions.h"

// Keep track of initialized state
static bool sIOCryptoed = false;

namespace mozilla {

void InitCryptoIOInterposer() {
  // Stub implementation for macOS
  // The CryptoIOInterposer functionality is currently only fully implemented
  // for Windows. On macOS, we provide stub implementations to satisfy the
  // linker and allow builds to complete.
  
  // Don't initialize twice
  if (sIOCryptoed) {
    return;
  }
  sIOCryptoed = true;
  
  // No-op on macOS - could be extended in the future to implement
  // macOS-specific file I/O interception if needed
}

void ClearCryptoIOInterposer() {
  // Stub implementation for macOS
  sIOCryptoed = false;
}



} // namespace mozilla

#endif // XP_MACOSX
