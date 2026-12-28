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

#pragma once

#include <windows.h>

#include <string>
#include <vector>

struct OpenHandleEntry {
  DWORD pid = 0;                 // 0 when process exited or kernel-only
  std::wstring process_name;     // e.g. L"explorer.exe", L"System", or empty
  std::wstring display_path;     // e.g. L"T:\\docs\\notes.txt" or L"T:\\"
};

struct OpenHandlesReport {
  int open_handle_count = 0;
  bool truncated = false;
  std::vector<OpenHandleEntry> entries;
};

// Resolves processes and paths currently holding open handles or mapped modules
// on `mountpoint` (or all mounted filesystems if `mountpoint == nullptr`).
// Returns false if `mountpoint` is not currently mounted.
bool GetOpenHandleReport(const wchar_t *mountpoint, OpenHandlesReport &report);

// Formats an OpenHandlesReport as a readable multi-line summary (e.g. for CLI
// output or fallback dialogs).
std::wstring FormatOpenHandleSummary(const OpenHandlesReport &report,
                                     size_t maxEntries = 20);
