#pragma once
/*
cppcryptfs : user-mode cryptographic virtual overlay filesystem.

Copyright (C) 2016-2026 Bailey Brown (github.com/bailey27/cppcryptfs)

cppcryptfs is based on the design of gocryptfs (github.com/rfjakob/gocryptfs)

The MIT License (MIT)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

#include <winfsp/winfsp.h>

#include <string>
#include <vector>

class CryptContext;

struct CryptWinFspOpenHandleSnapshot {
  std::wstring PlainPath;
  DWORD CreatorPid = 0;
  ULONGLONG OpenedTime100ns = 0;
  bool IsDirectory = false;
};

extern FSP_FILE_SYSTEM_INTERFACE g_CryptWinFspInterface;

// Precondition: WinFsp DLL has already been loaded via FspLoad(nullptr)
// (the default branch calls delay-loaded FspNtStatusFromWin32).
NTSTATUS CryptWinFspToNtStatus(DWORD dwError);

// Synchronized volume label persistence (returns true if a pending label change
// was present; writeOk reports whether write_updated_config_file succeeded).
bool CryptWinFspHasPendingVolumeLabelChange(CryptContext *con);
bool CryptWinFspPersistVolumeLabelIfChanged(CryptContext *con, bool &writeOk);
void CryptWinFspCleanupVolumeState(CryptContext *con);

// Returns a snapshot of currently open file contexts with active backing
// handles for the given volume context.
std::vector<CryptWinFspOpenHandleSnapshot>
CryptWinFspGetOpenHandles(CryptContext *con);
