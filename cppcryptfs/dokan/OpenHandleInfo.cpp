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

#include <ntstatus.h>
#define WIN32_NO_STATUS

#include <windows.h>
#include <psapi.h>
#include <winternl.h>

#include <algorithm>
#include <cstddef>
#include <cwctype>
#include <set>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "OpenHandleInfo.h"
#include "cryptdokan.h"

#pragma comment(lib, "psapi.lib")

namespace {

constexpr ULONG kObjectNameInformation = 1;
constexpr ULONG kObjectTypeInformation = 2;
constexpr ULONG kSystemProcessInformation = 5;
constexpr ULONG kSystemExtendedHandleInformation = 64;

constexpr size_t kInitialSysInfoBufferSize = 64 * 1024;
constexpr size_t kMaxSysInfoBufferSize = 256 * 1024 * 1024;
constexpr size_t kObjectInfoBufferSize = 64 * 1024;

constexpr DWORD kHandleQueryStallTimeoutMs = 100;
constexpr ULONGLONG kHandleScanBudgetMs = 2000;
constexpr int kMaxStalledHandleQueries = 16;
constexpr LONG kMaxLiveAbandonedThreads = 32;
constexpr ULONGLONG kCreateTimeSlack100ns = 10000000ULL; // 1 second

// CRT-free statics shared with abandoned helper threads (which may wake up
// during process teardown). Each active slot in g_stalledHandleSlots holds the
// kernel FILE_OBJECT pointer (when exposed) plus a fallback (pid, createTime,
// handleValue) key for Windows 11 24H2+ where entry.Object is zeroed without
// SeDebugPrivilege. Slots are cleared before CloseHandle(fileHandle).
struct StalledHandleSlot {
  volatile LONG state; // 0 = free, 1 = writing, 2 = active
  PVOID object;
  DWORD pid;
  ULONGLONG processCreateTime100ns;
  ULONG_PTR handleValue;
};

volatile LONG g_liveAbandonedNameQueryThreads = 0;
StalledHandleSlot g_stalledHandleSlots[kMaxLiveAbandonedThreads] = {};

using NtQuerySystemInformationFn = NTSTATUS(NTAPI *)(ULONG, PVOID, ULONG,
                                                     PULONG);
using NtQueryObjectFn = NTSTATUS(NTAPI *)(HANDLE, ULONG, PVOID, ULONG, PULONG);

struct SystemHandleTableEntryInfoEx {
  PVOID Object;
  ULONG_PTR UniqueProcessId;
  ULONG_PTR HandleValue;
  ULONG GrantedAccess;
  USHORT CreatorBackTraceIndex;
  USHORT ObjectTypeIndex;
  ULONG HandleAttributes;
  ULONG Reserved;
};

struct SystemHandleInformationEx {
  ULONG_PTR NumberOfHandles;
  ULONG_PTR Reserved;
  SystemHandleTableEntryInfoEx Handles[1];
};

struct ObjectTypeInformationHeader {
  UNICODE_STRING Name;
};

// Matches the Windows NT SYSTEM_PROCESS_INFORMATION layout, exposing
// CreateTime (which winternl.h hides inside Reserved1[48]).
struct SlopSystemProcessInformation {
  ULONG NextEntryOffset;
  ULONG NumberOfThreads;
  LARGE_INTEGER WorkingSetPrivateSize;
  ULONG HardFaultCount;
  ULONG NumberOfThreadsHighWatermark;
  ULONGLONG CycleTime;
  LARGE_INTEGER CreateTime;
  LARGE_INTEGER UserTime;
  LARGE_INTEGER KernelTime;
  UNICODE_STRING ImageName;
  KPRIORITY BasePriority;
  HANDLE UniqueProcessId;
};

static_assert(offsetof(SlopSystemProcessInformation, ImageName) ==
                  offsetof(SYSTEM_PROCESS_INFORMATION, ImageName),
              "ImageName offset must match winternl.h");
static_assert(offsetof(SlopSystemProcessInformation, UniqueProcessId) ==
                  offsetof(SYSTEM_PROCESS_INFORMATION, UniqueProcessId),
              "UniqueProcessId offset must match winternl.h");

struct UniqueHandle {
  HANDLE h = nullptr;
  UniqueHandle() = default;
  explicit UniqueHandle(HANDLE handle) : h(handle) {}
  ~UniqueHandle() { reset(); }
  UniqueHandle(const UniqueHandle &) = delete;
  UniqueHandle &operator=(const UniqueHandle &) = delete;
  UniqueHandle(UniqueHandle &&other) noexcept : h(other.h) {
    other.h = nullptr;
  }
  UniqueHandle &operator=(UniqueHandle &&other) noexcept {
    if (this != &other) {
      reset();
      h = other.h;
      other.h = nullptr;
    }
    return *this;
  }
  void reset(HANDLE newHandle = nullptr) noexcept {
    if (h != nullptr && h != INVALID_HANDLE_VALUE) {
      CloseHandle(h);
    }
    h = newHandle;
  }
  bool valid() const noexcept {
    return h != nullptr && h != INVALID_HANDLE_VALUE;
  }
};

struct NtdllApi {
  NtQuerySystemInformationFn querySystemInfo = nullptr;
  NtQueryObjectFn queryObject = nullptr;

  NtdllApi() noexcept {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
      querySystemInfo = reinterpret_cast<NtQuerySystemInformationFn>(
          GetProcAddress(ntdll, "NtQuerySystemInformation"));
      queryObject = reinterpret_cast<NtQueryObjectFn>(
          GetProcAddress(ntdll, "NtQueryObject"));
    }
  }
};

const NtdllApi &GetNtdllApi() noexcept {
  static const NtdllApi api;
  return api;
}

std::wstring UnicodeStringToWstring(const UNICODE_STRING &us) {
  if (!us.Buffer || us.Length == 0) {
    return L"";
  }
  return std::wstring(us.Buffer, us.Length / sizeof(WCHAR));
}

bool UnicodeStringEquals(const UNICODE_STRING &us, const wchar_t *lit) noexcept {
  if (!us.Buffer || !lit) {
    return false;
  }
  const size_t chars = us.Length / sizeof(WCHAR);
  const size_t litLen = wcslen(lit);
  return chars == litLen && wcsncmp(us.Buffer, lit, chars) == 0;
}

bool QuerySystemInformationBuffer(ULONG infoClass, std::vector<BYTE> &out) {
  const auto &api = GetNtdllApi();
  if (!api.querySystemInfo) {
    return false;
  }

  out.resize(kInitialSysInfoBufferSize);
  while (out.size() <= kMaxSysInfoBufferSize) {
    ULONG retLen = 0;
    NTSTATUS status = api.querySystemInfo(
        infoClass, out.data(), static_cast<ULONG>(out.size()), &retLen);
    if (status == STATUS_INFO_LENGTH_MISMATCH) {
      if (out.size() >= kMaxSysInfoBufferSize) {
        break;
      }
      size_t nextSize = (std::min)(out.size() * 2, kMaxSysInfoBufferSize);
      if (retLen > nextSize && retLen <= kMaxSysInfoBufferSize) {
        const size_t withMargin =
            (kMaxSysInfoBufferSize - static_cast<size_t>(retLen) >= 64 * 1024)
                ? static_cast<size_t>(retLen) + 64 * 1024
                : kMaxSysInfoBufferSize;
        nextSize = withMargin;
      }
      out.resize(nextSize);
      continue;
    }
    if (!NT_SUCCESS(status)) {
      out.clear();
      return false;
    }
    return true;
  }

  out.clear();
  return false;
}

// GetFileType and NtQueryObject(ObjectNameInformation) can block indefinitely
// on synchronous handles with pending I/O (such as named pipes). Run them on a
// helper thread sharing a ref-counted Win32 heap block so a stalled thread can
// be safely abandoned without touching CRT/C++ state.
struct NameQueryBlock {
  enum State : LONG {
    Busy = 0,
    Done = 1,
    Abandoned = 2,
  };

  volatile LONG refCount;
  volatile LONG state;
  HANDLE requestEvent;
  HANDLE doneEvent;
  NtQueryObjectFn ntQueryObject;

  HANDLE fileHandle;
  StalledHandleSlot *stalledSlot;
  bool isDisk;
  NTSTATUS status;
  alignas(UNICODE_STRING) BYTE buffer[kObjectInfoBufferSize];
};

void ReleaseNameQueryBlock(NameQueryBlock *block) noexcept {
  if (InterlockedDecrement(&block->refCount) == 0) {
    if (block->requestEvent) {
      CloseHandle(block->requestEvent);
    }
    if (block->doneEvent) {
      CloseHandle(block->doneEvent);
    }
    HeapFree(GetProcessHeap(), 0, block);
  }
}

DWORD WINAPI NameQueryThreadProc(LPVOID param) noexcept {
  auto *block = static_cast<NameQueryBlock *>(param);

  for (;;) {
    WaitForSingleObject(block->requestEvent, INFINITE);
    if (!block->fileHandle) {
      break;
    }

    block->isDisk = (GetFileType(block->fileHandle) == FILE_TYPE_DISK);
    if (block->isDisk) {
      ULONG retLen = 0;
      block->status = block->ntQueryObject(
          block->fileHandle, kObjectNameInformation, block->buffer,
          sizeof(block->buffer), &retLen);
    }

    if (InterlockedCompareExchange(&block->state, NameQueryBlock::Done,
                                   NameQueryBlock::Busy) ==
        NameQueryBlock::Abandoned) {
      // Clear the stalled-handle slot BEFORE closing fileHandle so the kernel
      // cannot free and reuse the FILE_OBJECT address while it is still listed.
      if (block->stalledSlot) {
        InterlockedExchange(&block->stalledSlot->state, 0);
      }
      CloseHandle(block->fileHandle);
      InterlockedDecrement(&g_liveAbandonedNameQueryThreads);
      break;
    }

    SetEvent(block->doneEvent);
  }

  ReleaseNameQueryBlock(block);
  return 0;
}

enum class QueryStatus {
  Completed,
  Stalled,
  Failed,
};

class FileNameQueryWorker {
public:
  FileNameQueryWorker(NtQueryObjectFn ntQueryObject, DWORD timeoutMs) noexcept
      : m_ntQueryObject(ntQueryObject), m_timeoutMs(timeoutMs) {}

  ~FileNameQueryWorker() {
    if (m_block) {
      m_block->fileHandle = nullptr;
      SetEvent(m_block->requestEvent);
      ReleaseNameQueryBlock(m_block);
    }
  }

  FileNameQueryWorker(const FileNameQueryWorker &) = delete;
  FileNameQueryWorker &operator=(const FileNameQueryWorker &) = delete;

  // Takes ownership of fileHandle.
  QueryStatus Query(HANDLE fileHandle, PVOID kernelObject, DWORD sourcePid,
                    ULONGLONG processCreateTime100ns, ULONG_PTR sourceHandle,
                    std::wstring &outKernelName) {
    outKernelName.clear();
    if (!fileHandle || fileHandle == INVALID_HANDLE_VALUE) {
      return QueryStatus::Completed;
    }
    if (!m_ntQueryObject || !EnsureThread()) {
      CloseHandle(fileHandle);
      return QueryStatus::Failed;
    }

    m_block->fileHandle = fileHandle;
    m_block->stalledSlot = nullptr;
    m_block->isDisk = false;
    m_block->status = STATUS_UNSUCCESSFUL;
    InterlockedExchange(&m_block->state, NameQueryBlock::Busy);
    SetEvent(m_block->requestEvent);

    if (WaitForSingleObject(m_block->doneEvent, m_timeoutMs) != WAIT_OBJECT_0) {
      // Reserve a stalled-handle slot and increment the live-abandoned count
      // BEFORE transitioning state to Abandoned so NameQueryThreadProc sees
      // stalledSlot via the full barrier of InterlockedCompareExchange.
      StalledHandleSlot *claimedSlot = nullptr;
      for (LONG s = 0; s < kMaxLiveAbandonedThreads; ++s) {
        if (InterlockedCompareExchange(&g_stalledHandleSlots[s].state, 1, 0) ==
            0) {
          g_stalledHandleSlots[s].object = kernelObject;
          g_stalledHandleSlots[s].pid = sourcePid;
          g_stalledHandleSlots[s].processCreateTime100ns =
              processCreateTime100ns;
          g_stalledHandleSlots[s].handleValue = sourceHandle;
          InterlockedExchange(&g_stalledHandleSlots[s].state, 2);
          claimedSlot = &g_stalledHandleSlots[s];
          break;
        }
      }
      m_block->stalledSlot = claimedSlot;
      InterlockedIncrement(&g_liveAbandonedNameQueryThreads);

      if (InterlockedCompareExchange(&m_block->state, NameQueryBlock::Abandoned,
                                     NameQueryBlock::Busy) ==
          NameQueryBlock::Busy) {
        ReleaseNameQueryBlock(m_block);
        m_block = nullptr;
        return QueryStatus::Stalled;
      }

      // Completed right as we timed out; undo abandon bookkeeping and drain.
      if (claimedSlot) {
        InterlockedExchange(&claimedSlot->state, 0);
      }
      m_block->stalledSlot = nullptr;
      InterlockedDecrement(&g_liveAbandonedNameQueryThreads);
      WaitForSingleObject(m_block->doneEvent, INFINITE);
    }

    CloseHandle(fileHandle);

    if (m_block->isDisk && NT_SUCCESS(m_block->status)) {
      const auto *nameInfo =
          reinterpret_cast<const UNICODE_STRING *>(m_block->buffer);
      outKernelName = UnicodeStringToWstring(*nameInfo);
    }
    return QueryStatus::Completed;
  }

private:
  bool EnsureThread() noexcept {
    if (m_block) {
      return true;
    }

    auto *block = static_cast<NameQueryBlock *>(
        HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(NameQueryBlock)));
    if (!block) {
      return false;
    }

    block->refCount = 1;
    block->ntQueryObject = m_ntQueryObject;
    block->requestEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    block->doneEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!block->requestEvent || !block->doneEvent) {
      ReleaseNameQueryBlock(block);
      return false;
    }

    InterlockedIncrement(&block->refCount);
    HANDLE thread =
        CreateThread(nullptr, 0, NameQueryThreadProc, block, 0, nullptr);
    if (!thread) {
      InterlockedDecrement(&block->refCount);
      ReleaseNameQueryBlock(block);
      return false;
    }

    CloseHandle(thread);
    m_block = block;
    return true;
  }

  NtQueryObjectFn m_ntQueryObject;
  DWORD m_timeoutMs;
  NameQueryBlock *m_block = nullptr;
};

struct ProcessBasicInfo {
  std::wstring name;
  ULONGLONG createTime100ns = 0;
};

std::unordered_map<DWORD, ProcessBasicInfo> EnumerateProcesses() {
  std::unordered_map<DWORD, ProcessBasicInfo> result;
  std::vector<BYTE> buffer;
  if (!QuerySystemInformationBuffer(kSystemProcessInformation, buffer) ||
      buffer.size() < sizeof(SlopSystemProcessInformation)) {
    return result;
  }

  const BYTE *base = buffer.data();
  const BYTE *end = base + buffer.size();
  const BYTE *cur = base;

  for (;;) {
    if (static_cast<size_t>(end - cur) < sizeof(SlopSystemProcessInformation)) {
      break;
    }
    const auto *info =
        reinterpret_cast<const SlopSystemProcessInformation *>(cur);
    const DWORD pid = static_cast<DWORD>(
        reinterpret_cast<uintptr_t>(info->UniqueProcessId));
    if (pid != 0) {
      ProcessBasicInfo pinfo;
      pinfo.name = UnicodeStringToWstring(info->ImageName);
      if (pinfo.name.empty() && pid == 4) {
        pinfo.name = L"System";
      }
      if (info->CreateTime.QuadPart > 0) {
        pinfo.createTime100ns =
            static_cast<ULONGLONG>(info->CreateTime.QuadPart);
      }
      result.emplace(pid, std::move(pinfo));
    }
    if (info->NextEntryOffset == 0) {
      break;
    }
    if (info->NextEntryOffset > static_cast<size_t>(end - cur)) {
      break;
    }
    cur += info->NextEntryOffset;
  }

  return result;
}

std::wstring QueryProcessFullPath(DWORD pid) {
  if (pid == 0 || pid == 4) {
    return L"";
  }
  UniqueHandle proc(
      OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
  if (!proc.valid()) {
    return L"";
  }
  std::wstring buf(MAX_PATH, L'\0');
  for (;;) {
    DWORD len = static_cast<DWORD>(buf.size());
    if (QueryFullProcessImageNameW(proc.h, 0, &buf[0], &len)) {
      buf.resize(len);
      return buf;
    }
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || buf.size() >= 32768) {
      return L"";
    }
    buf.resize(buf.size() * 2);
  }
}

std::wstring BaseNameFromPath(const std::wstring &fullPath) {
  const size_t pos = fullPath.find_last_of(L"\\/");
  if (pos == std::wstring::npos) {
    return fullPath;
  }
  return fullPath.substr(pos + 1);
}

std::wstring StripTrailingBackslashes(std::wstring s) {
  while (!s.empty() && s.back() == L'\\') {
    s.pop_back();
  }
  return s;
}

std::wstring StripDataStreamSuffix(std::wstring s) {
  static constexpr wchar_t kDefaultStream[] = L"::$DATA";
  constexpr size_t kDefaultStreamLen = 7;
  if (s.size() >= kDefaultStreamLen &&
      _wcsicmp(s.c_str() + s.size() - kDefaultStreamLen, kDefaultStream) == 0) {
    s.resize(s.size() - kDefaultStreamLen);
    return s;
  }
  static constexpr wchar_t kNamedDataSuffix[] = L":$DATA";
  constexpr size_t kNamedDataSuffixLen = 6;
  const size_t lastSlash = s.rfind(L'\\');
  const size_t colonPos =
      s.find(L':', lastSlash == std::wstring::npos ? 0 : lastSlash + 1);
  if (colonPos != std::wstring::npos &&
      s.size() > colonPos + kNamedDataSuffixLen &&
      _wcsicmp(s.c_str() + s.size() - kNamedDataSuffixLen,
               kNamedDataSuffix) == 0) {
    s.resize(s.size() - kNamedDataSuffixLen);
  }
  return s;
}

std::wstring FormatDisplayPath(const std::wstring &mountpoint,
                               const std::wstring &relativePathRaw) {
  std::wstring base = StripTrailingBackslashes(mountpoint);
  std::wstring rel = StripDataStreamSuffix(relativePathRaw);

  if (rel.empty()) {
    rel = L"\\";
  } else if (rel.front() != L'\\') {
    rel.insert(rel.begin(), L'\\');
  }
  while (rel.size() > 1 && rel.back() == L'\\') {
    rel.pop_back();
  }

  return base + rel;
}

std::wstring FoldCaseWindows(const std::wstring &s) {
  if (s.empty()) {
    return L"";
  }
  const int needed = LCMapStringEx(
      LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, s.data(),
      static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr, 0);
  if (needed > 0) {
    std::wstring folded(static_cast<size_t>(needed), L'\0');
    if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, s.data(),
                      static_cast<int>(s.size()), &folded[0], needed, nullptr,
                      nullptr, 0) == needed) {
      return folded;
    }
  }
  std::wstring fallback = s;
  for (wchar_t &ch : fallback) {
    ch = static_cast<wchar_t>(towupper(ch));
  }
  return fallback;
}

std::wstring PathKeyForVolume(const VolumeOpenHandlesSnapshot &vol,
                              const std::wstring &displayPath) {
  return vol.case_insensitive ? FoldCaseWindows(displayPath) : displayPath;
}

struct TargetVolume {
  size_t index = 0;
  std::wstring deviceNameNoSlash;
};

bool MatchKernelPathToVolume(const std::wstring &kernelPath,
                             const std::vector<VolumeOpenHandlesSnapshot> &vols,
                             const std::vector<TargetVolume> &targets,
                             size_t &outVolIndex,
                             std::wstring &outDisplayPath) {
  if (kernelPath.empty()) {
    return false;
  }
  for (const auto &t : targets) {
    const size_t vlen = t.deviceNameNoSlash.size();
    if (vlen == 0 || kernelPath.size() < vlen) {
      continue;
    }
    if (_wcsnicmp(kernelPath.c_str(), t.deviceNameNoSlash.c_str(), vlen) != 0) {
      continue;
    }
    if (kernelPath.size() == vlen) {
      outVolIndex = t.index;
      outDisplayPath = FormatDisplayPath(vols[t.index].mountpoint, L"\\");
      return true;
    }
    if (kernelPath[vlen] == L'\\') {
      outVolIndex = t.index;
      outDisplayPath =
          FormatDisplayPath(vols[t.index].mountpoint, kernelPath.substr(vlen));
      return true;
    }
  }
  return false;
}

struct FoundUsage {
  DWORD pid = 0;
  size_t volumeIndex = 0;
  std::wstring displayPath;
};

void MarkAllSnapshotPidsInaccessible(
    const std::vector<VolumeOpenHandlesSnapshot> &vols,
    std::unordered_set<DWORD> &inaccessiblePids) {
  for (const auto &vol : vols) {
    for (const auto &snap : vol.handles) {
      if (snap.creator_pid != 0) {
        inaccessiblePids.insert(snap.creator_pid);
      }
    }
  }
}

void ScanSystemHandles(
    const std::unordered_map<DWORD, ProcessBasicInfo> &processMap,
    const std::vector<VolumeOpenHandlesSnapshot> &vols,
    const std::vector<TargetVolume> &targets, ULONGLONG deadline,
    std::vector<FoundUsage> &findings,
    std::unordered_set<DWORD> &scannedHandlePids,
    std::unordered_set<DWORD> &inaccessiblePids, bool &outTruncated) {
  const auto &api = GetNtdllApi();
  if (!api.querySystemInfo || !api.queryObject || targets.empty()) {
    return;
  }

  if (InterlockedCompareExchange(&g_liveAbandonedNameQueryThreads, 0, 0) >=
      kMaxLiveAbandonedThreads) {
    outTruncated = true;
    MarkAllSnapshotPidsInaccessible(vols, inaccessiblePids);
    return;
  }

  // Open a temporary File object before snapshotting system handles so we can
  // discover the kernel's ObjectTypeIndex for File objects and skip the ~90%
  // of system handles that are not File handles before calling DuplicateHandle.
  UniqueHandle probeFile(CreateFileW(L"\\\\.\\NUL", 0,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     nullptr, OPEN_EXISTING, 0, nullptr));

  std::vector<BYTE> handleBuffer;
  if (!QuerySystemInformationBuffer(kSystemExtendedHandleInformation,
                                    handleBuffer) ||
      handleBuffer.size() < offsetof(SystemHandleInformationEx, Handles)) {
    outTruncated = true;
    MarkAllSnapshotPidsInaccessible(vols, inaccessiblePids);
    return;
  }

  const auto *table =
      reinterpret_cast<const SystemHandleInformationEx *>(handleBuffer.data());
  const size_t maxEntries =
      (handleBuffer.size() - offsetof(SystemHandleInformationEx, Handles)) /
      sizeof(SystemHandleTableEntryInfoEx);
  const size_t numHandles =
      static_cast<size_t>((std::min)(
          static_cast<ULONG_PTR>(maxEntries), table->NumberOfHandles));

  const DWORD myPid = GetCurrentProcessId();
  bool haveFileTypeIndex = false;
  USHORT fileTypeIndex = 0;
  if (probeFile.valid()) {
    const ULONG_PTR probeVal = reinterpret_cast<ULONG_PTR>(probeFile.h);
    for (size_t i = 0; i < numHandles; ++i) {
      const auto &entry = table->Handles[i];
      if (entry.UniqueProcessId == myPid && entry.HandleValue == probeVal) {
        fileTypeIndex = entry.ObjectTypeIndex;
        haveFileTypeIndex = true;
        break;
      }
    }
    probeFile.reset();
  }

  // Prioritize known WinFsp creator PIDs first so unrelated lower-PID
  // processes holding blocked synchronous named pipes cannot starve the scan.
  std::unordered_set<DWORD> priorityPids;
  for (const auto &vol : vols) {
    for (const auto &snap : vol.handles) {
      if (snap.creator_pid != 0) {
        priorityPids.insert(snap.creator_pid);
      }
    }
  }

  std::vector<size_t> scanOrder;
  std::vector<size_t> otherIndices;
  for (size_t i = 0; i < numHandles; ++i) {
    const auto &entry = table->Handles[i];
    if (haveFileTypeIndex && entry.ObjectTypeIndex != fileTypeIndex) {
      continue;
    }
    if (entry.UniqueProcessId == 0 || entry.UniqueProcessId == myPid ||
        entry.HandleValue == 0) {
      continue;
    }
    const DWORD pid = static_cast<DWORD>(entry.UniqueProcessId);
    if (priorityPids.count(pid) > 0) {
      scanOrder.push_back(i);
    } else {
      otherIndices.push_back(i);
    }
  }
  scanOrder.insert(scanOrder.end(), otherIndices.begin(), otherIndices.end());

  std::unordered_map<DWORD, HANDLE> dupProcCache;
  struct CacheGuard {
    std::unordered_map<DWORD, HANDLE> &cache;
    ~CacheGuard() {
      for (auto &kv : cache) {
        if (kv.second) {
          CloseHandle(kv.second);
        }
      }
    }
  } cacheGuard{dupProcCache};

  std::unordered_set<PVOID> stalledObjects;
  std::set<std::tuple<DWORD, ULONGLONG, ULONG_PTR>> stalledHandleKeys;
  for (LONG s = 0; s < kMaxLiveAbandonedThreads; ++s) {
    if (InterlockedCompareExchange(&g_stalledHandleSlots[s].state, 0, 0) == 2) {
      if (g_stalledHandleSlots[s].object) {
        stalledObjects.insert(g_stalledHandleSlots[s].object);
      } else if (g_stalledHandleSlots[s].pid != 0) {
        stalledHandleKeys.emplace(
            g_stalledHandleSlots[s].pid,
            g_stalledHandleSlots[s].processCreateTime100ns,
            g_stalledHandleSlots[s].handleValue);
      }
    }
  }

  std::vector<BYTE> typeBuf(haveFileTypeIndex ? 0 : 4096);
  FileNameQueryWorker nameWorker(api.queryObject, kHandleQueryStallTimeoutMs);
  const HANDLE myProc = GetCurrentProcess();
  int stallCount = 0;

  size_t cutoffPos = scanOrder.size();
  for (size_t pos = 0; pos < scanOrder.size(); ++pos) {
    if ((pos & 0xFF) == 0 && GetTickCount64() >= deadline) {
      outTruncated = true;
      cutoffPos = pos;
      break;
    }

    const auto &entry = table->Handles[scanOrder[pos]];
    const DWORD pid = static_cast<DWORD>(entry.UniqueProcessId);

    ULONGLONG procCreateTime = 0;
    if (!entry.Object) {
      auto pit = processMap.find(pid);
      if (pit != processMap.end()) {
        procCreateTime = pit->second.createTime100ns;
      }
    }

    if (entry.Object) {
      if (stalledObjects.count(entry.Object) > 0) {
        continue;
      }
    } else if (stalledHandleKeys.count(
                   std::make_tuple(pid, procCreateTime, entry.HandleValue)) >
               0) {
      continue;
    }

    HANDLE hProc = nullptr;
    auto it = dupProcCache.find(pid);
    if (it != dupProcCache.end()) {
      hProc = it->second;
    } else {
      UniqueHandle opened(OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid));
      auto ins = dupProcCache.emplace(pid, nullptr);
      if (opened.valid()) {
        ins.first->second = opened.h;
        hProc = opened.h;
        opened.h = nullptr;
        scannedHandlePids.insert(pid);
      } else {
        inaccessiblePids.insert(pid);
      }
    }
    if (!hProc) {
      continue;
    }

    HANDLE hCopy = nullptr;
    if (!DuplicateHandle(hProc, reinterpret_cast<HANDLE>(entry.HandleValue),
                         myProc, &hCopy, 0, FALSE, 0)) {
      if (!DuplicateHandle(hProc, reinterpret_cast<HANDLE>(entry.HandleValue),
                           myProc, &hCopy, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        continue;
      }
    }

    if (!haveFileTypeIndex) {
      ULONG retLen = 0;
      NTSTATUS st = api.queryObject(
          hCopy, kObjectTypeInformation, typeBuf.data(),
          static_cast<ULONG>(typeBuf.size()), &retLen);
      if (!NT_SUCCESS(st)) {
        CloseHandle(hCopy);
        continue;
      }
      const auto *typeInfo =
          reinterpret_cast<const ObjectTypeInformationHeader *>(typeBuf.data());
      if (!UnicodeStringEquals(typeInfo->Name, L"File")) {
        CloseHandle(hCopy);
        continue;
      }
    }

    std::wstring kernelName;
    const QueryStatus qStatus = nameWorker.Query(
        hCopy, entry.Object, pid, procCreateTime, entry.HandleValue,
        kernelName);
    if (qStatus == QueryStatus::Failed) {
      outTruncated = true;
      cutoffPos = pos;
      break;
    }
    if (qStatus == QueryStatus::Stalled) {
      if (entry.Object) {
        stalledObjects.insert(entry.Object);
      } else {
        stalledHandleKeys.emplace(pid, procCreateTime, entry.HandleValue);
      }
      const LONG liveAbandoned = InterlockedCompareExchange(
          &g_liveAbandonedNameQueryThreads, 0, 0);
      if (++stallCount >= kMaxStalledHandleQueries ||
          liveAbandoned >= kMaxLiveAbandonedThreads ||
          GetTickCount64() >= deadline) {
        outTruncated = true;
        cutoffPos = pos + 1;
        break;
      }
      continue;
    }

    size_t volIdx = 0;
    std::wstring displayPath;
    if (MatchKernelPathToVolume(kernelName, vols, targets, volIdx,
                                displayPath)) {
      findings.push_back(FoundUsage{pid, volIdx, std::move(displayPath)});
    }
  }

  // If the handle scan stopped early, mark PIDs in the unscanned tail as
  // uninspected so WinFsp snapshot merging still includes co-holders past the
  // cutoff instead of dropping them.
  if (cutoffPos < scanOrder.size()) {
    for (size_t j = cutoffPos; j < scanOrder.size(); ++j) {
      const auto &entry = table->Handles[scanOrder[j]];
      inaccessiblePids.insert(static_cast<DWORD>(entry.UniqueProcessId));
    }
  }
}

// Note: In a 32-bit (WOW64) build, EnumProcessModulesEx fails with
// ERROR_PARTIAL_COPY on 64-bit targets; WinFsp open-context snapshots still
// provide fallback coverage for unmatched paths.
void ScanLoadedModules(
    const std::unordered_map<DWORD, ProcessBasicInfo> &processMap,
    const std::vector<VolumeOpenHandlesSnapshot> &vols,
    const std::vector<TargetVolume> &targets, ULONGLONG deadline,
    const std::unordered_set<DWORD> &scannedHandlePids,
    std::vector<FoundUsage> &findings,
    std::unordered_set<DWORD> &inaccessiblePids, bool &outTruncated) {
  if (targets.empty()) {
    return;
  }

  const DWORD myPid = GetCurrentProcessId();
  std::vector<HMODULE> modules;
  std::wstring mappedNameBuf(1024, L'\0');

  for (const auto &kv : processMap) {
    if (GetTickCount64() >= deadline) {
      outTruncated = true;
      MarkAllSnapshotPidsInaccessible(vols, inaccessiblePids);
      break;
    }

    const DWORD pid = kv.first;
    if (pid == 0 || pid == 4 || pid == myPid) {
      continue;
    }

    UniqueHandle proc(
        OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!proc.valid()) {
      // Only mark inaccessible if this PID had no File handles scanned in
      // ScanSystemHandles (so an inaccessible mapped-module-only process is
      // preserved without re-attributing inherited file handles).
      if (scannedHandlePids.count(pid) == 0) {
        inaccessiblePids.insert(pid);
      }
      continue;
    }

    modules.resize(256);
    DWORD neededBytes = 0;
    bool ok = false;
    for (int attempt = 0; attempt < 3; ++attempt) {
      if (!EnumProcessModulesEx(
              proc.h, modules.data(),
              static_cast<DWORD>(modules.size() * sizeof(HMODULE)),
              &neededBytes, LIST_MODULES_ALL)) {
        break;
      }
      const size_t count = neededBytes / sizeof(HMODULE);
      if (count <= modules.size()) {
        modules.resize(count);
        ok = true;
        break;
      }
      modules.resize(count + 64);
    }
    if (!ok) {
      continue;
    }

    for (HMODULE mod : modules) {
      DWORD len = 0;
      for (;;) {
        len = GetMappedFileNameW(proc.h, mod, &mappedNameBuf[0],
                                 static_cast<DWORD>(mappedNameBuf.size()));
        if (len == 0) {
          break;
        }
        if (len < mappedNameBuf.size() - 1 || mappedNameBuf.size() >= 32768) {
          break;
        }
        mappedNameBuf.resize((std::min)(mappedNameBuf.size() * 2,
                                        static_cast<size_t>(32768)));
      }
      if (len == 0) {
        continue;
      }
      std::wstring kernelName(mappedNameBuf.data(), len);
      size_t volIdx = 0;
      std::wstring displayPath;
      if (MatchKernelPathToVolume(kernelName, vols, targets, volIdx,
                                  displayPath)) {
        findings.push_back(FoundUsage{pid, volIdx, std::move(displayPath)});
      }
    }
  }
}

} // namespace

bool GetOpenHandleReport(const wchar_t *mountpoint, OpenHandlesReport &report) {
  report = OpenHandlesReport{};

  std::vector<VolumeOpenHandlesSnapshot> volumes;
  if (!get_open_handle_snapshots(mountpoint, volumes)) {
    return false;
  }

  const int rawCount = get_open_handle_count(mountpoint);
  int snapCount = 0;
  for (const auto &v : volumes) {
    snapCount += static_cast<int>(v.handles.size());
  }
  if (rawCount < 0 && snapCount == 0) {
    return false;
  }
  report.open_handle_count = (std::max)(rawCount, snapCount);

  if (report.open_handle_count <= 0) {
    return true;
  }

  std::vector<TargetVolume> targets;
  targets.reserve(volumes.size());
  for (size_t i = 0; i < volumes.size(); ++i) {
    if (!volumes[i].volume_device_name.empty()) {
      TargetVolume tv;
      tv.index = i;
      tv.deviceNameNoSlash =
          StripTrailingBackslashes(volumes[i].volume_device_name);
      if (!tv.deviceNameNoSlash.empty()) {
        targets.push_back(std::move(tv));
      }
    }
  }

  const auto processMap = EnumerateProcesses();
  const ULONGLONG scanDeadline = GetTickCount64() + kHandleScanBudgetMs;

  std::vector<FoundUsage> osFindings;
  std::unordered_set<DWORD> scannedHandlePids;
  std::unordered_set<DWORD> inaccessiblePids;
  // Both OS scanners skip our own PID; keep it in inaccessiblePids so any
  // handle held by slopcryptfs.exe itself is preserved from WinFsp snapshots.
  inaccessiblePids.insert(GetCurrentProcessId());

  ScanSystemHandles(processMap, volumes, targets, scanDeadline, osFindings,
                    scannedHandlePids, inaccessiblePids, report.truncated);

  // Loaded EXEs/DLLs always retain a non-directory WinFsp file context while
  // mapped; skip the module scan when only directories are open.
  bool hasNonDirSnapshot = false;
  for (const auto &v : volumes) {
    for (const auto &s : v.handles) {
      if (!s.is_directory) {
        hasNonDirSnapshot = true;
        break;
      }
    }
    if (hasNonDirSnapshot) {
      break;
    }
  }
  if (hasNonDirSnapshot || snapCount == 0) {
    ScanLoadedModules(processMap, volumes, targets, scanDeadline,
                      scannedHandlePids, osFindings, inaccessiblePids,
                      report.truncated);
  }

  // Track which (volumeIndex, normalizedPath) pairs were already matched by a
  // live OS handle or loaded module.
  std::set<std::pair<size_t, std::wstring>> coveredPaths;
  for (const auto &f : osFindings) {
    coveredPaths.emplace(f.volumeIndex,
                         PathKeyForVolume(volumes[f.volumeIndex], f.displayPath));
  }

  // Merge WinFsp open-handle snapshots for:
  // 1) Handles opened by processes we could not inspect (elevated / SYSTEM /
  //    PPL) that are still alive.
  // 2) Open handles whose paths were not found in the OS scan (e.g. mapped
  //    data sections after handle close, stalled handle queries, or kernel /
  //    exited-process references).
  std::vector<FoundUsage> allFindings = std::move(osFindings);
  for (size_t v = 0; v < volumes.size(); ++v) {
    const auto &vol = volumes[v];
    for (const auto &snap : vol.handles) {
      std::wstring displayPath =
          FormatDisplayPath(vol.mountpoint, snap.plain_path);
      std::wstring pathKey = PathKeyForVolume(vol, displayPath);

      bool creatorAlive = false;
      if (snap.creator_pid != 0) {
        auto pit = processMap.find(snap.creator_pid);
        if (pit != processMap.end()) {
          const ULONGLONG pCreate = pit->second.createTime100ns;
          creatorAlive =
              (pCreate == 0 || snap.opened_time_100ns == 0 ||
               pCreate <= snap.opened_time_100ns + kCreateTimeSlack100ns);
        }
      }

      if (creatorAlive && inaccessiblePids.count(snap.creator_pid) > 0) {
        allFindings.push_back(
            FoundUsage{snap.creator_pid, v, std::move(displayPath)});
      } else if (coveredPaths.count({v, pathKey}) == 0) {
        allFindings.push_back(FoundUsage{creatorAlive ? snap.creator_pid : 0, v,
                                         std::move(displayPath)});
      }
    }
  }

  // Deduplicate by (pid, volumeIndex, normalizedPath) and resolve process names.
  std::set<std::tuple<DWORD, size_t, std::wstring>> seen;
  std::unordered_map<DWORD, std::wstring> pidNameCache;

  report.entries.reserve(allFindings.size());
  for (auto &f : allFindings) {
    std::wstring pathKey = PathKeyForVolume(volumes[f.volumeIndex], f.displayPath);
    if (!seen.emplace(f.pid, f.volumeIndex, std::move(pathKey)).second) {
      continue;
    }

    OpenHandleEntry entry;
    entry.pid = f.pid;
    entry.display_path = std::move(f.displayPath);

    if (f.pid != 0) {
      auto nit = pidNameCache.find(f.pid);
      if (nit == pidNameCache.end()) {
        std::wstring name;
        auto pit = processMap.find(f.pid);
        if (pit != processMap.end()) {
          name = pit->second.name;
        }
        if (name.empty()) {
          std::wstring fullPath = QueryProcessFullPath(f.pid);
          if (!fullPath.empty()) {
            name = BaseNameFromPath(fullPath);
          }
        }
        nit = pidNameCache.emplace(f.pid, std::move(name)).first;
      }
      entry.process_name = nit->second;
    }

    report.entries.push_back(std::move(entry));
  }

  std::sort(report.entries.begin(), report.entries.end(),
            [](const OpenHandleEntry &a, const OpenHandleEntry &b) {
              const bool aUnknown = (a.pid == 0 && a.process_name.empty());
              const bool bUnknown = (b.pid == 0 && b.process_name.empty());
              if (aUnknown != bUnknown) {
                return !aUnknown;
              }
              const int nameCmp =
                  _wcsicmp(a.process_name.c_str(), b.process_name.c_str());
              if (nameCmp != 0) {
                return nameCmp < 0;
              }
              if (a.pid != b.pid) {
                return a.pid < b.pid;
              }
              const int pathCmp =
                  _wcsicmp(a.display_path.c_str(), b.display_path.c_str());
              if (pathCmp != 0) {
                return pathCmp < 0;
              }
              return wcscmp(a.display_path.c_str(), b.display_path.c_str()) < 0;
            });

  return true;
}

std::wstring FormatOpenHandleSummary(const OpenHandlesReport &report,
                                     size_t maxEntries) {
  std::wstring out;
  if (report.entries.empty()) {
    if (report.open_handle_count > 0) {
      out = L"  (Unknown): (" + std::to_wstring(report.open_handle_count) +
            L" open handle(s) detected)";
    }
  } else {
    const size_t limit =
        (maxEntries == 0) ? report.entries.size()
                          : (std::min)(report.entries.size(), maxEntries);

    for (size_t i = 0; i < limit; ++i) {
      const auto &e = report.entries[i];
      if (i > 0) {
        out += L"\n";
      }
      out += L"  ";
      if (!e.process_name.empty()) {
        out += e.process_name;
        if (e.pid != 0) {
          out += L" (PID " + std::to_wstring(e.pid) + L")";
        }
      } else if (e.pid != 0) {
        out += L"PID " + std::to_wstring(e.pid);
      } else {
        out += L"(System / Unknown)";
      }
      out += L": ";
      out += e.display_path;
    }

    if (report.entries.size() > limit) {
      out += L"\n  ... and " +
             std::to_wstring(report.entries.size() - limit) + L" more";
    }
  }

  if (report.truncated) {
    if (!out.empty()) {
      out += L"\n";
    }
    out += L"  (Note: handle scan incomplete; some processes may not be listed)";
  }

  return out;
}
