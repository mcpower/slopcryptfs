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
#include <winfsp/winfsp.h>

#include <assert.h>
#include <limits.h>
#include <string.h>

#include <atomic>
#include <cstdlib>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "config/cryptconfig.h"
#include "context/cryptcontext.h"
#include "crypt/cryptdefs.h"
#include "file/cryptfile.h"
#include "filename/cryptfilename.h"
#include "util/fileutil.h"
#include "util/util.h"

#include "FileNameEnc.h"
#include "cryptdokan.h"
#include "cryptdokanpriv.h"
#include "cryptwinfsp_ops.h"

using namespace std;

namespace {

constexpr UINT64 kCryptAllocationUnit = 4096;

struct CryptFileContext {
  SRWLOCK HandleLock = SRWLOCK_INIT;
  SRWLOCK PathLock = SRWLOCK_INIT;
  HANDLE Handle = INVALID_HANDLE_VALUE;
  PVOID DirBuffer = nullptr;
  wstring PlainPath;
  shared_ptr<CryptOpenFile> OpenFileLock;
  bool IsDirectory = false;
  bool IsNamedStream = false;
  bool OpenFilesTracked = false;
  bool HandleReadable = false;
  bool HandleWritable = false;
  bool HandleHasSacl = false;
  DWORD HandleExtraAccess = 0;
  DWORD CreatorPid = 0;
  ULONGLONG OpenedTime100ns = 0;
  std::atomic<bool> HasBackingHandle{false};
};

DWORD GetOperationProcessIdSafe() noexcept {
  FSP_FILE_SYSTEM_OPERATION_CONTEXT *opCtx =
      FspFileSystemGetOperationContext();
  if (!opCtx || !opCtx->Request) {
    return 0;
  }
  if (opCtx->Request->Kind == FspFsctlTransactCreateKind) {
    return FSP_FSCTL_TRANSACT_REQ_TOKEN_PID(
        opCtx->Request->Req.Create.AccessToken);
  }
  return 0;
}

ULONGLONG GetCurrentTime100ns() noexcept {
  FILETIME ft = {};
  GetSystemTimeAsFileTime(&ft);
  return (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) |
         static_cast<ULONGLONG>(ft.dwLowDateTime);
}

template <typename Fn>
NTSTATUS RunWinFspStatusCallback(Fn &&fn) noexcept {
  try {
    return fn();
  } catch (const std::bad_alloc &) {
    return STATUS_INSUFFICIENT_RESOURCES;
  } catch (...) {
    return STATUS_UNSUCCESSFUL;
  }
}

template <typename Fn>
void RunWinFspVoidCallback(Fn &&fn) noexcept {
  try {
    fn();
  } catch (...) {
  }
}

struct BackingHandleGuard {
  HANDLE Handle = INVALID_HANDLE_VALUE;
  explicit BackingHandleGuard(HANDLE h = INVALID_HANDLE_VALUE) : Handle(h) {}
  BackingHandleGuard(const BackingHandleGuard &) = delete;
  BackingHandleGuard &operator=(const BackingHandleGuard &) = delete;
  ~BackingHandleGuard() {
    if (Handle != INVALID_HANDLE_VALUE) {
      CloseHandle(Handle);
    }
  }
  HANDLE Release() noexcept {
    HANDLE h = Handle;
    Handle = INVALID_HANDLE_VALUE;
    return h;
  }
};

mutex g_VolumeLabelMutex;
unordered_map<CryptContext *, bool> g_VolumeLabelDirty;

mutex g_OpenContextsMutex;
unordered_map<CryptContext *, unordered_set<CryptFileContext *>> g_OpenContexts;

struct ScopedSrwShared {
  PSRWLOCK Lock;
  explicit ScopedSrwShared(PSRWLOCK lock) : Lock(lock) {
    AcquireSRWLockShared(Lock);
  }
  ~ScopedSrwShared() { ReleaseSRWLockShared(Lock); }
  ScopedSrwShared(const ScopedSrwShared &) = delete;
  ScopedSrwShared &operator=(const ScopedSrwShared &) = delete;
};

struct ScopedSrwExclusive {
  PSRWLOCK Lock;
  explicit ScopedSrwExclusive(PSRWLOCK lock) : Lock(lock) {
    AcquireSRWLockExclusive(Lock);
  }
  ~ScopedSrwExclusive() { ReleaseSRWLockExclusive(Lock); }
  ScopedSrwExclusive(const ScopedSrwExclusive &) = delete;
  ScopedSrwExclusive &operator=(const ScopedSrwExclusive &) = delete;
};

inline CryptContext *GetCryptContext(FSP_FILE_SYSTEM *FileSystem) {
  return static_cast<CryptContext *>(FileSystem->UserContext);
}

inline wstring CopyPlainPath(CryptFileContext *ctx) {
  ScopedSrwShared lock(&ctx->PathLock);
  return ctx->PlainPath;
}

inline void UpdatePlainPath(CryptFileContext *ctx, const wstring &newPath) {
  ScopedSrwExclusive lock(&ctx->PathLock);
  ctx->PlainPath = newPath;
}

void RegisterOpenContext(CryptContext *con, CryptFileContext *ctx) {
  lock_guard<mutex> lock(g_OpenContextsMutex);
  g_OpenContexts[con].insert(ctx);
}

void UnregisterOpenContext(CryptContext *con, CryptFileContext *ctx) {
  lock_guard<mutex> lock(g_OpenContextsMutex);
  auto it = g_OpenContexts.find(con);
  if (it != g_OpenContexts.end()) {
    it->second.erase(ctx);
  }
}

bool PathsMatchForRename(CryptContext *con, const wstring &a, const wstring &b) {
  if (con->IsCaseInsensitive() || con->GetConfig()->m_PlaintextNames) {
    return _wcsicmp(a.c_str(), b.c_str()) == 0;
  }
  return wcscmp(a.c_str(), b.c_str()) == 0;
}

bool PathHasPrefix(CryptContext *con, const wstring &path,
                   const wstring &prefix, WCHAR delim) {
  if (path.size() <= prefix.size() || path[prefix.size()] != delim) {
    return false;
  }
  if (con->IsCaseInsensitive() || con->GetConfig()->m_PlaintextNames) {
    return _wcsnicmp(path.c_str(), prefix.c_str(), prefix.size()) == 0;
  }
  return wcsncmp(path.c_str(), prefix.c_str(), prefix.size()) == 0;
}

wstring StripDefaultDataStream(LPCWSTR path) {
  if (!path) {
    return L"";
  }
  wstring s(path);
  static constexpr WCHAR kDefaultStream[] = L"::$DATA";
  constexpr size_t kDefaultStreamLen = 7;
  if (s.size() >= kDefaultStreamLen &&
      _wcsicmp(s.c_str() + s.size() - kDefaultStreamLen, kDefaultStream) == 0) {
    s.resize(s.size() - kDefaultStreamLen);
  }
  return s;
}

wstring NormalizePathForRenameMatch(LPCWSTR path) {
  wstring s = StripDefaultDataStream(path);
  static constexpr WCHAR kDataSuffix[] = L":$DATA";
  constexpr size_t kDataSuffixLen = 6;
  const size_t lastSlash = s.rfind(L'\\');
  const size_t colonPos = s.find(L':', lastSlash == wstring::npos ? 0 : lastSlash + 1);
  if (colonPos != wstring::npos && s.size() > colonPos + kDataSuffixLen &&
      _wcsicmp(s.c_str() + s.size() - kDataSuffixLen, kDataSuffix) == 0) {
    s.resize(s.size() - kDataSuffixLen);
  }
  return s;
}

// Updates PlainPath across all sibling open handles affected by a file, stream,
// or directory rename so ReadDirectory / GetStreamInfo do not read stale paths.
// Lock ordering: g_OpenContextsMutex -> sibling->PathLock (leaf lock).
void UpdateSiblingPathsOnRename(CryptContext *con, const wstring &oldPathRaw,
                                const wstring &newPathRaw, bool isDir) {
  const wstring oldPath = NormalizePathForRenameMatch(oldPathRaw.c_str());
  const wstring newPath = NormalizePathForRenameMatch(newPathRaw.c_str());
  lock_guard<mutex> lock(g_OpenContextsMutex);
  auto it = g_OpenContexts.find(con);
  if (it == g_OpenContexts.end()) {
    return;
  }
  for (CryptFileContext *sibling : it->second) {
    ScopedSrwExclusive plock(&sibling->PathLock);
    const wstring sibNorm =
        NormalizePathForRenameMatch(sibling->PlainPath.c_str());
    if (PathsMatchForRename(con, sibNorm, oldPath)) {
      sibling->PlainPath = newPath;
    } else if (PathHasPrefix(con, sibNorm, oldPath, L':')) {
      sibling->PlainPath = newPath + sibNorm.substr(oldPath.size());
    } else if (isDir && PathHasPrefix(con, sibNorm, oldPath, L'\\')) {
      sibling->PlainPath = newPath + sibNorm.substr(oldPath.size());
    }
  }
}

bool IsRootStreamPath(LPCWSTR fileName) {
  return fileName != nullptr && fileName[0] == L'\\' && fileName[1] == L':';
}

bool IsProtectedForwardConfigPath(const CryptContext *con, LPCWSTR fileName) {
  if (!con || !fileName) {
    return false;
  }
  CryptConfig *config = con->GetConfig();
  if (config->m_reverse || !config->m_PlaintextNames) {
    return false;
  }
  wstring base;
  if (!get_file_stream(fileName, &base, nullptr)) {
    base = fileName;
  }
  // FileNameEnc::AssignPlainPath strips a '\' immediately before ':', so
  // normalize trailing backslashes here to prevent \gocryptfs.conf\::$DATA
  // or \gocryptfs.conf\:ads bypasses.
  while (base.size() > 1 && base.back() == L'\\') {
    base.pop_back();
  }
  const wstring cfgPath = wstring(L"\\") + CONFIG_NAME;
  if (_wcsicmp(base.c_str(), cfgPath.c_str()) == 0) {
    return true;
  }
  // On NTFS with 8.3 short-name generation, PlaintextNames forwards 8.3 aliases
  // (e.g. \GOCRYP~1.CON) directly to NTFS under \\?\. Resolve top-level '~'
  // names via FindFirstFileW to verify they do not alias gocryptfs.conf.
  if (base.size() > 1 && base[0] == L'\\' &&
      base.find(L'\\', 1) == wstring::npos &&
      base.find(L'~', 1) != wstring::npos &&
      base.find_first_of(L"*?") == wstring::npos &&
      !config->m_basedir.empty()) {
    wstring backing = config->m_basedir;
    if (backing.back() == L'\\') {
      backing.pop_back();
    }
    backing += base;
    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW(backing.c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
      FindClose(hFind);
      if (_wcsicmp(fd.cFileName, CONFIG_NAME) == 0) {
        return true;
      }
    }
  }
  return false;
}

bool IsNamedStreamPath(LPCWSTR fileName) {
  wstring stream;
  if (!get_file_stream(fileName, nullptr, &stream)) {
    return false;
  }
  return !stream.empty() && wcscmp(stream.c_str(), L":") != 0 &&
         _wcsicmp(stream.c_str(), L"::$DATA") != 0;
}

UINT64 MaxPlaintextFileSize(const CryptContext *con) {
  const UINT64 cipherBs =
      static_cast<UINT64>(con->GetConfig()->GetCipherBS());
  const UINT64 maxBlocks =
      (static_cast<UINT64>(LLONG_MAX) - FILE_HEADER_LEN) / cipherBs;
  return maxBlocks * static_cast<UINT64>(PLAIN_BS);
}

bool TryGetFinalEncPath(HANDLE handle, wstring &outPath) {
  WCHAR stackBuf[MAX_PATH + 16];
  DWORD len = GetFinalPathNameByHandleW(
      handle, stackBuf, static_cast<DWORD>(std::size(stackBuf)),
      FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  if (len == 0) {
    return false;
  }
  if (len < std::size(stackBuf)) {
    outPath.assign(stackBuf, len);
    return true;
  }
  vector<WCHAR> heapBuf(len + 1);
  DWORD len2 = GetFinalPathNameByHandleW(
      handle, heapBuf.data(), static_cast<DWORD>(heapBuf.size()),
      FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  if (len2 == 0 || len2 >= heapBuf.size()) {
    return false;
  }
  outPath.assign(heapBuf.data(), len2);
  return true;
}

bool TryGetOperationSessionId(DWORD &theirSessionId, bool &hasAccessToken) {
  hasAccessToken = false;
  FSP_FILE_SYSTEM_OPERATION_CONTEXT *opCtx = FspFileSystemGetOperationContext();
  FSP_FSCTL_TRANSACT_REQ *req = opCtx ? opCtx->Request : nullptr;

  UINT64 rawToken = 0;
  if (req != nullptr) {
    if (req->Kind == FspFsctlTransactCreateKind) {
      rawToken = req->Req.Create.AccessToken;
    } else if (req->Kind == FspFsctlTransactSetInformationKind &&
               (req->Req.SetInformation.FileInformationClass == 10 ||
                req->Req.SetInformation.FileInformationClass == 65)) {
      rawToken = req->Req.SetInformation.Info.Rename.AccessToken;
    }
  }

  HANDLE tokenHandle = FSP_FSCTL_TRANSACT_REQ_TOKEN_HANDLE(rawToken);
  UINT32 pid = FSP_FSCTL_TRANSACT_REQ_TOKEN_PID(rawToken);
  if (tokenHandle != nullptr || pid != 0) {
    hasAccessToken = true;
  }

  if (tokenHandle != nullptr) {
    // Do not fall back to ProcessIdToSessionId when an impersonated token
    // handle is present, as the token's session may differ from the process.
    return GetSessionIdFromToken(tokenHandle, theirSessionId);
  }

  if (pid != 0 && ProcessIdToSessionId(pid, &theirSessionId)) {
    return true;
  }

  return false;
}

bool DenyOtherSession(const CryptContext *con, bool failClosedIfNoToken = true) {
  if (!con->m_denyOtherSessions && !con->m_denyServices) {
    return false;
  }

  DWORD theirSessionId = 0xffffffff;
  bool hasToken = false;
  if (!TryGetOperationSessionId(theirSessionId, hasToken)) {
    if (!hasToken && !failClosedIfNoToken) {
      return false;
    }
    const DWORD lastErr = GetLastError();
    DbgPrint(L"Unable to get sessionId for remote requestor, LastErr = %u\n",
             lastErr);
    return true;
  }

  if (theirSessionId == 0) {
    if (con->m_denyServices) {
      DbgPrint(L"Denied access by a service\n");
    }
    return con->m_denyServices;
  }

  if (!con->m_denyOtherSessions) {
    return false;
  }

  if (have_sessionid()) {
    const bool deny = (theirSessionId != get_sessionid());
    if (deny) {
      DbgPrint(L"Denied access by other session %u\n", theirSessionId);
    }
    return deny;
  }

  DbgPrint(L"Denied access because deny other sessions is active without "
           L"own session id\n");
  return true;
}

void CopyNormalizedName(CryptContext *con, LPCWSTR origFileName,
                        LPCWSTR normalizedPath,
                        FSP_FSCTL_FILE_INFO *FileInfo) {
  if (!con->IsCaseInsensitive() || !origFileName || !normalizedPath ||
      !FileInfo) {
    return;
  }
  FSP_FSCTL_OPEN_FILE_INFO *openInfo = FspFileSystemGetOpenFileInfo(FileInfo);
  if (!openInfo || !openInfo->NormalizedName ||
      openInfo->NormalizedNameSize == 0) {
    return;
  }
  const size_t normLen = wcslen(normalizedPath);
  if (normLen != wcslen(origFileName)) {
    return;
  }
  const size_t bytes = normLen * sizeof(WCHAR);
  if (bytes < FSP_FSCTL_TRANSACT_PATH_SIZEMAX &&
      bytes <= openInfo->NormalizedNameSize) {
    memcpy(openInfo->NormalizedName, normalizedPath, bytes);
    openInfo->NormalizedNameSize = static_cast<UINT16>(bytes);
  }
}

void PopulateFspFileInfo(const BY_HANDLE_FILE_INFORMATION &bhfi,
                         bool isNamedStream, FSP_FSCTL_FILE_INFO *FileInfo) {
  memset(FileInfo, 0, sizeof(*FileInfo));
  DWORD attrs = bhfi.dwFileAttributes;
  if (isNamedStream) {
    attrs &= ~FILE_ATTRIBUTE_DIRECTORY;
    if (attrs == 0) {
      attrs = FILE_ATTRIBUTE_NORMAL;
    }
  }
  FileInfo->FileAttributes = attrs;
  FileInfo->ReparseTag = 0;
  if (!isNamedStream && (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
    FileInfo->FileSize = 0;
    FileInfo->AllocationSize = 0;
  } else {
    FileInfo->FileSize =
        (static_cast<UINT64>(bhfi.nFileSizeHigh) << 32) |
        static_cast<UINT64>(bhfi.nFileSizeLow);
    FileInfo->AllocationSize =
        ((FileInfo->FileSize + kCryptAllocationUnit - 1) /
         kCryptAllocationUnit) *
        kCryptAllocationUnit;
  }
  FileInfo->CreationTime =
      reinterpret_cast<const LARGE_INTEGER *>(&bhfi.ftCreationTime)->QuadPart;
  FileInfo->LastAccessTime =
      reinterpret_cast<const LARGE_INTEGER *>(&bhfi.ftLastAccessTime)->QuadPart;
  FileInfo->LastWriteTime =
      reinterpret_cast<const LARGE_INTEGER *>(&bhfi.ftLastWriteTime)->QuadPart;
  FileInfo->ChangeTime = FileInfo->LastWriteTime;
  FileInfo->IndexNumber =
      (static_cast<UINT64>(bhfi.nFileIndexHigh) << 32) |
      static_cast<UINT64>(bhfi.nFileIndexLow);
  FileInfo->HardLinks = 0;
}

NTSTATUS FillFileInfoFromHandle(CryptContext *con, HANDLE handle,
                                LPCWSTR plainPath, bool isNamedStream,
                                FSP_FSCTL_FILE_INFO *FileInfo) {
  BY_HANDLE_FILE_INFORMATION bhfi;
  memset(&bhfi, 0, sizeof(bhfi));

  if (isNamedStream) {
    // On NTFS, GetFileInformationByHandle on a directory ADS reports
    // FILE_ATTRIBUTE_DIRECTORY, which causes get_file_information() to skip
    // adjust_file_size_down. Handle named streams directly so directory ADS
    // always reports its decrypted stream size without FILE_ATTRIBUTE_DIRECTORY.
    if (!GetFileInformationByHandle(handle, &bhfi)) {
      // Fallback for ReFS files with 128-bit IDs where
      // GetFileInformationByHandle may fail with ERROR_INVALID_FUNCTION.
      FILE_BASIC_INFO bi = {};
      FILE_STANDARD_INFO si = {};
      if (!GetFileInformationByHandleEx(handle, FileBasicInfo, &bi,
                                        sizeof(bi)) ||
          !GetFileInformationByHandleEx(handle, FileStandardInfo, &si,
                                        sizeof(si))) {
        DWORD err = GetLastError();
        return CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
      }
      bhfi.dwFileAttributes = bi.FileAttributes;
      bhfi.nFileSizeLow = si.EndOfFile.LowPart;
      bhfi.nFileSizeHigh = static_cast<DWORD>(si.EndOfFile.HighPart);
      bhfi.ftCreationTime.dwLowDateTime = bi.CreationTime.LowPart;
      bhfi.ftCreationTime.dwHighDateTime =
          static_cast<DWORD>(bi.CreationTime.HighPart);
      bhfi.ftLastAccessTime.dwLowDateTime = bi.LastAccessTime.LowPart;
      bhfi.ftLastAccessTime.dwHighDateTime =
          static_cast<DWORD>(bi.LastAccessTime.HighPart);
      bhfi.ftLastWriteTime.dwLowDateTime = bi.LastWriteTime.LowPart;
      bhfi.ftLastWriteTime.dwHighDateTime =
          static_cast<DWORD>(bi.LastWriteTime.HighPart);
    }
    LARGE_INTEGER sz;
    sz.LowPart = bhfi.nFileSizeLow;
    sz.HighPart = bhfi.nFileSizeHigh;
    if (sz.QuadPart > 0) {
      if (!adjust_file_size_down(
              sz, con->GetConfig()->GetCipherBlockOverhead())) {
        return STATUS_DATA_ERROR;
      }
      bhfi.nFileSizeLow = sz.LowPart;
      bhfi.nFileSizeHigh = sz.HighPart;
    }
  } else {
    unique_ptr<FileNameEnc> enc;
    auto getEncPath = [con, plainPath, &enc]() -> LPCWSTR {
      if (!enc) {
        enc.reset(new FileNameEnc(con, plainPath));
      }
      LPCWSTR ep = static_cast<LPCWSTR>(*enc);
      if (!ep) {
        throw static_cast<int>(ERROR_INVALID_PARAMETER);
      }
      return ep;
    };

    if (get_file_information(con, getEncPath, plainPath, handle, &bhfi) != 0) {
      DWORD err = GetLastError();
      return CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
    }
  }

  PopulateFspFileInfo(bhfi, isNamedStream, FileInfo);

  FILE_BASIC_INFO basicInfo = {};
  if (GetFileInformationByHandleEx(handle, FileBasicInfo, &basicInfo,
                                   sizeof(basicInfo))) {
    FileInfo->CreationTime =
        static_cast<UINT64>(basicInfo.CreationTime.QuadPart);
    FileInfo->LastAccessTime =
        static_cast<UINT64>(basicInfo.LastAccessTime.QuadPart);
    FileInfo->LastWriteTime =
        static_cast<UINT64>(basicInfo.LastWriteTime.QuadPart);
    FileInfo->ChangeTime = static_cast<UINT64>(basicInfo.ChangeTime.QuadPart);
  }
  return STATUS_SUCCESS;
}

void CloseBackingHandleLocked(CryptContext *con, CryptFileContext *ctx) {
  if (ctx->Handle != INVALID_HANDLE_VALUE) {
    // Own the handle in a guard immediately so CloseHandle always runs even if
    // CopyPlainPath or CloseFile throws on OOM.
    BackingHandleGuard hGuard(ctx->Handle);
    ctx->Handle = INVALID_HANDLE_VALUE;
    ctx->HandleReadable = false;
    ctx->HandleWritable = false;
    ctx->HandleHasSacl = false;
    ctx->HandleExtraAccess = 0;

    con->m_open_handles.erase(hGuard.Handle);
    ctx->HasBackingHandle.store(false, std::memory_order_release);
    if (ctx->OpenFilesTracked) {
      ctx->OpenFilesTracked = false;
      try {
        wstring plainPath = CopyPlainPath(ctx);
        con->m_openfiles.CloseFile(plainPath.c_str(), hGuard.Handle);
      } catch (...) {
        // Under OOM, BackingHandleGuard still guarantees CloseHandle(h) runs
        // and WinFspClose still frees ctx without hitting CloseFile's assert.
      }
    }
    ctx->OpenFileLock.reset();
  }
}

bool IsOwnerOrPrivilegeError(DWORD err) {
  return err == ERROR_INVALID_OWNER || err == ERROR_INVALID_PRIMARY_GROUP ||
         err == ERROR_PRIVILEGE_NOT_HELD;
}

// Applies sd to handle. Returns false only if sd carried an explicit DACL that
// could not be applied (with LastError set), so Create can fail closed instead
// of leaving a weaker inherited ACL.
bool ApplySecurityDescriptorToHandle(HANDLE handle, PSECURITY_DESCRIPTOR sd) {
  if (!sd || !IsValidSecurityDescriptor(sd)) {
    return true;
  }
  SECURITY_INFORMATION secInfo = 0;
  PSID sid = nullptr;
  BOOL defaulted = FALSE;
  BOOL present = FALSE;
  PACL acl = nullptr;
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  bool hasDacl = false;

  if (GetSecurityDescriptorOwner(sd, &sid, &defaulted) && sid != nullptr) {
    secInfo |= OWNER_SECURITY_INFORMATION;
  }
  if (GetSecurityDescriptorGroup(sd, &sid, &defaulted) && sid != nullptr) {
    secInfo |= GROUP_SECURITY_INFORMATION;
  }
  if (GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted) && present) {
    hasDacl = true;
    secInfo |= DACL_SECURITY_INFORMATION;
    if (GetSecurityDescriptorControl(sd, &control, &revision)) {
      if (control & SE_DACL_PROTECTED) {
        secInfo |= PROTECTED_DACL_SECURITY_INFORMATION;
      } else {
        secInfo |= UNPROTECTED_DACL_SECURITY_INFORMATION;
      }
    }
  }
  if (have_security_name_privilege() &&
      GetSecurityDescriptorSacl(sd, &present, &acl, &defaulted) && present) {
    secInfo |= SACL_SECURITY_INFORMATION;
  }
  if (secInfo == 0) {
    return true;
  }
  if (SetKernelObjectSecurity(handle, secInfo, sd)) {
    return true;
  }

  // WinFsp synthesizes SDs carrying the requestor's Owner/Group SID (e.g.,
  // BUILTIN\Administrators for elevated terminals or SYSTEM for services).
  // Unelevated cppcryptfs cannot assign those Owner/Group SIDs, so strip
  // Owner/Group (and SACL if unprivileged) and retry so the DACL still applies.
  DWORD err = GetLastError();
  if (IsOwnerOrPrivilegeError(err) || err == ERROR_ACCESS_DENIED) {
    SECURITY_INFORMATION retryInfo =
        secInfo & ~(OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION);
    if (retryInfo != 0 && SetKernelObjectSecurity(handle, retryInfo, sd)) {
      return true;
    }
    retryInfo &= ~SACL_SECURITY_INFORMATION;
    if (retryInfo != 0 && SetKernelObjectSecurity(handle, retryInfo, sd)) {
      return true;
    }
    err = GetLastError();
  }
  if (hasDacl) {
    SetLastError(err ? err : ERROR_ACCESS_DENIED);
    return false;
  }
  return true;
}

void CleanupFailedCreateObject(CryptContext *con, LPCWSTR encPath, bool isDir,
                               bool isNamedStream) {
  if (!encPath) {
    return;
  }
  const wstring baseEnc = StripDefaultDataStream(encPath);
  if (!isNamedStream) {
    DWORD attr = GetFileAttributesW(baseEnc.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY)) {
      DWORD cleared = attr & ~FILE_ATTRIBUTE_READONLY;
      SetFileAttributesW(baseEnc.c_str(),
                         cleared ? cleared : FILE_ATTRIBUTE_NORMAL);
    }
  }
  if (isDir) {
    delete_directory(con, baseEnc.c_str());
  } else if (isNamedStream) {
    DeleteFileW(encPath);
  } else {
    delete_file(con, baseEnc.c_str());
  }
}

SECURITY_INFORMATION QuerySecurityMask(bool includeSacl) {
  SECURITY_INFORMATION mask = OWNER_SECURITY_INFORMATION |
                              GROUP_SECURITY_INFORMATION |
                              DACL_SECURITY_INFORMATION;
  if (includeSacl && have_security_name_privilege()) {
    mask |= SACL_SECURITY_INFORMATION;
  }
  return mask;
}

void DeleteNamedStreamsOnBackingFile(HANDLE mainHandle) {
  wstring finalPath;
  if (!TryGetFinalEncPath(mainHandle, finalPath)) {
    return;
  }
  WIN32_FIND_STREAM_DATA fsd = {};
  HANDLE hFind =
      FindFirstStreamW(finalPath.c_str(), FindStreamInfoStandard, &fsd, 0);
  if (hFind == INVALID_HANDLE_VALUE) {
    return;
  }
  vector<wstring> streamsToDelete;
  do {
    if (fsd.cStreamName[0] == L':' &&
        _wcsicmp(fsd.cStreamName, L"::$DATA") != 0) {
      streamsToDelete.push_back(finalPath + fsd.cStreamName);
    }
  } while (FindNextStreamW(hFind, &fsd));
  FindClose(hFind);

  for (const auto &s : streamsToDelete) {
    DeleteFileW(s.c_str());
  }
}

NTSTATUS WinFspGetVolumeInfo(FSP_FILE_SYSTEM *FileSystem,
                             FSP_FSCTL_VOLUME_INFO *VolumeInfo) {
  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    CryptConfig *config = con->GetConfig();

    if (config->m_basedir.empty()) {
      return STATUS_ACCESS_DENIED;
    }

    wstring basedir = config->m_basedir;
    if (basedir.back() != L'\\') {
      basedir.push_back(L'\\');
    }

    ULARGE_INTEGER freeAvail = {};
    ULARGE_INTEGER totalBytes = {};
    ULARGE_INTEGER totalFree = {};
    if (!GetDiskFreeSpaceExW(basedir.c_str(), &freeAvail, &totalBytes,
                             &totalFree)) {
      return CryptWinFspToNtStatus(GetLastError());
    }

    VolumeInfo->TotalSize = totalBytes.QuadPart;
    VolumeInfo->FreeSize = freeAvail.QuadPart;

    wstring volumeName;
    {
      lock_guard<mutex> lock(g_VolumeLabelMutex);
      volumeName = config->m_VolumeName;
    }

    const size_t maxChars =
        sizeof(VolumeInfo->VolumeLabel) / sizeof(VolumeInfo->VolumeLabel[0]);
    const size_t copyChars =
        (volumeName.size() < maxChars) ? volumeName.size() : maxChars;
    memcpy(VolumeInfo->VolumeLabel, volumeName.c_str(),
           copyChars * sizeof(WCHAR));
    VolumeInfo->VolumeLabelLength =
        static_cast<UINT16>(copyChars * sizeof(WCHAR));

    return STATUS_SUCCESS;
  });
}

NTSTATUS WinFspSetVolumeLabel(FSP_FILE_SYSTEM *FileSystem, PWSTR VolumeLabel,
                              FSP_FSCTL_VOLUME_INFO *VolumeInfo) {
  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    if (con->m_read_only) {
      return STATUS_MEDIA_WRITE_PROTECTED;
    }

    CryptConfig *config = con->GetConfig();
    wstring label = VolumeLabel ? VolumeLabel : L"";
    if (label.size() > MAX_VOLUME_NAME_LENGTH) {
      label.erase(MAX_VOLUME_NAME_LENGTH);
    }
    {
      lock_guard<mutex> lock(g_VolumeLabelMutex);
      if (config->m_VolumeName != label) {
        config->m_VolumeName = label;
        g_VolumeLabelDirty[con] = true;
      }
    }
    return WinFspGetVolumeInfo(FileSystem, VolumeInfo);
  });
}

NTSTATUS WinFspGetSecurityByName(FSP_FILE_SYSTEM *FileSystem, PWSTR FileName,
                                 PUINT32 PFileAttributes,
                                 PSECURITY_DESCRIPTOR SecurityDescriptor,
                                 SIZE_T *PSecurityDescriptorSize) {
  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);

    if (DenyOtherSession(con)) {
      return STATUS_ACCESS_DENIED;
    }

    if (wcschr(FileName, L'*') || wcschr(FileName, L'?') ||
        IsRootStreamPath(FileName)) {
      return STATUS_OBJECT_NAME_INVALID;
    }

    if (rt_is_reverse_config_file(con, FileName) ||
        IsProtectedForwardConfigPath(con, FileName)) {
      return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    const bool isNamedStream = IsNamedStreamPath(FileName);

    FileNameEnc filePath(con, FileName);
    const WCHAR *encPath = static_cast<const WCHAR *>(filePath);
    if (!encPath) {
      DWORD err = GetLastError();
      return CryptWinFspToNtStatus(err ? err : ERROR_PATH_NOT_FOUND);
    }

    DWORD access = FILE_READ_ATTRIBUTES;
    const bool wantSacl =
        (PSecurityDescriptorSize != nullptr) && have_security_name_privilege();
    if (PSecurityDescriptorSize != nullptr) {
      access |= READ_CONTROL;
      if (wantSacl) {
        access |= ACCESS_SYSTEM_SECURITY;
      }
    }

    BackingHandleGuard handleGuard(CreateFileW(
        encPath, access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    bool haveSaclAccess = wantSacl;
    if (handleGuard.Handle == INVALID_HANDLE_VALUE && wantSacl) {
      DWORD saclErr = GetLastError();
      if (saclErr == ERROR_ACCESS_DENIED ||
          saclErr == ERROR_PRIVILEGE_NOT_HELD ||
          saclErr == ERROR_INVALID_PARAMETER) {
        access &= ~ACCESS_SYSTEM_SECURITY;
        haveSaclAccess = false;
        handleGuard.Handle = CreateFileW(
            encPath, access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      }
    }
    if (handleGuard.Handle == INVALID_HANDLE_VALUE) {
      return CryptWinFspToNtStatus(GetLastError());
    }

    if (PFileAttributes != nullptr) {
      FILE_ATTRIBUTE_TAG_INFO attrInfo = {};
      if (!GetFileInformationByHandleEx(handleGuard.Handle,
                                        FileAttributeTagInfo, &attrInfo,
                                        sizeof(attrInfo))) {
        return CryptWinFspToNtStatus(GetLastError());
      }
      DWORD attrs = attrInfo.FileAttributes;
      if (isNamedStream) {
        attrs &= ~FILE_ATTRIBUTE_DIRECTORY;
        if (attrs == 0) {
          attrs = FILE_ATTRIBUTE_NORMAL;
        }
      }
      *PFileAttributes = attrs;
    }

    if (PSecurityDescriptorSize != nullptr) {
      SECURITY_INFORMATION secInfo =
          OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
          DACL_SECURITY_INFORMATION |
          (haveSaclAccess ? SACL_SECURITY_INFORMATION : 0);
      DWORD bufLen =
          SecurityDescriptor ? static_cast<DWORD>(*PSecurityDescriptorSize) : 0;
      DWORD needed = 0;
      if (!GetKernelObjectSecurity(handleGuard.Handle, secInfo,
                                   SecurityDescriptor, bufLen, &needed)) {
        DWORD err = GetLastError();
        *PSecurityDescriptorSize = needed;
        return (err == ERROR_INSUFFICIENT_BUFFER)
                   ? STATUS_BUFFER_OVERFLOW
                   : CryptWinFspToNtStatus(err);
      }
      *PSecurityDescriptorSize = needed;
    }

    return STATUS_SUCCESS;
  });
}

NTSTATUS WinFspCreate(FSP_FILE_SYSTEM *FileSystem, PWSTR FileName,
                      UINT32 CreateOptions, UINT32 GrantedAccess,
                      UINT32 FileAttributes,
                      PSECURITY_DESCRIPTOR SecurityDescriptor,
                      UINT64 AllocationSize, PVOID *PFileContext,
                      FSP_FSCTL_FILE_INFO *FileInfo) {
  UNREFERENCED_PARAMETER(AllocationSize);
  *PFileContext = nullptr;

  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);

    if (DenyOtherSession(con)) {
      return STATUS_ACCESS_DENIED;
    }
    if (con->m_read_only) {
      return STATUS_MEDIA_WRITE_PROTECTED;
    }
    if (wcschr(FileName, L'*') || wcschr(FileName, L'?') ||
        IsRootStreamPath(FileName)) {
      return STATUS_OBJECT_NAME_INVALID;
    }
    if (IsProtectedForwardConfigPath(con, FileName)) {
      return STATUS_ACCESS_DENIED;
    }

    const bool isNamedStream = IsNamedStreamPath(FileName);
    if (isNamedStream && (CreateOptions & FILE_DIRECTORY_FILE) != 0) {
      return STATUS_NOT_A_DIRECTORY;
    }
    const bool isDir =
        !isNamedStream && ((CreateOptions & FILE_DIRECTORY_FILE) != 0);

    string actual_encrypted;
    FileNameEnc filePath(con, FileName,
                         isNamedStream ? nullptr : &actual_encrypted);
    const WCHAR *encPath = static_cast<const WCHAR *>(filePath);
    if (!encPath) {
      DWORD err = GetLastError();
      return CryptWinFspToNtStatus(err ? err : ERROR_PATH_NOT_FOUND);
    }

    // If creating a named stream on a non-existent base file, NTFS creates the
    // base file implicitly; track its longname sidecar and CaseCache entry too.
    bool implicitBaseFileCreated = false;
    wstring implicitBasePlain;
    wstring implicitBaseEnc;
    string implicitBaseActualEncrypted;
    if (isNamedStream) {
      wstring basePlain;
      if (get_file_stream(FileName, &basePlain, nullptr) &&
          !basePlain.empty()) {
        FileNameEnc baseEncObj(con, basePlain.c_str(),
                               &implicitBaseActualEncrypted);
        const WCHAR *baseEncPtr = static_cast<const WCHAR *>(baseEncObj);
        if (baseEncPtr &&
            GetFileAttributesW(baseEncPtr) == INVALID_FILE_ATTRIBUTES &&
            GetLastError() == ERROR_FILE_NOT_FOUND) {
          implicitBaseFileCreated = true;
          implicitBasePlain = baseEncObj.CorrectCasePath();
          implicitBaseEnc = baseEncPtr;
        }
      }
    }

    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = SecurityDescriptor;
    sa.bInheritHandle = FALSE;

    // Declaration order guarantees reverse destruction order:
    //   1. handleGuard (closes raw handle if not yet transferred to ctx)
    //   2. rollback (closes ctx->Handle while ctx is live, then deletes object)
    //   3. ctx (frees CryptFileContext last)
    unique_ptr<CryptFileContext> ctx;

    struct CreatedObjectRollback {
      CryptContext *Con = nullptr;
      CryptFileContext *Ctx = nullptr;
      wstring TargetEnc;
      bool IsDir = false;
      bool IsNamedStream = false;
      bool Active = false;
      ~CreatedObjectRollback() noexcept {
        if (!Active) {
          return;
        }
        try {
          if (Ctx) {
            CloseBackingHandleLocked(Con, Ctx);
          }
          CleanupFailedCreateObject(Con, TargetEnc.c_str(), IsDir,
                                    IsNamedStream);
        } catch (...) {
        }
      }
    };
    CreatedObjectRollback rollback;
    rollback.Con = con;
    rollback.TargetEnc = implicitBaseFileCreated ? implicitBaseEnc : encPath;
    rollback.IsDir = implicitBaseFileCreated ? false : isDir;
    rollback.IsNamedStream = implicitBaseFileCreated ? false : isNamedStream;

    BackingHandleGuard handleGuard;
    bool handleReadable = false;
    bool handleWritable = false;
    bool handleHasSacl = false;
    DWORD handleExtraAccess = 0;

    if (isDir) {
      // Create the directory with default security first so a restrictive
      // caller SD cannot block gocryptfs.diriv creation or opening the
      // directory handle, then apply SecurityDescriptor once setup succeeds.
      if (!CreateDirectoryW(encPath, nullptr)) {
        return CryptWinFspToNtStatus(GetLastError());
      }
      rollback.Active = true;

      if (!create_dir_iv(con, encPath)) {
        DWORD err = GetLastError();
        return CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
      }

      if (!actual_encrypted.empty()) {
        const wstring baseEnc = StripDefaultDataStream(encPath);
        if (!write_encrypted_long_name(baseEnc.c_str(), actual_encrypted)) {
          DWORD err = GetLastError();
          return CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
        }
      }

      DWORD cleanAttr = FileAttributes & ~FILE_ATTRIBUTE_NORMAL;
      if (cleanAttr != 0) {
        SetFileAttributesW(encPath, cleanAttr | FILE_ATTRIBUTE_DIRECTORY);
      }

      const DWORD callerExtra =
          GrantedAccess & (DELETE | WRITE_DAC | WRITE_OWNER);
      DWORD dirExtra = callerExtra;
      if (SecurityDescriptor != nullptr) {
        dirExtra |= WRITE_DAC | WRITE_OWNER;
      }
      const bool wantSacl = have_security_name_privilege() &&
                            ((GrantedAccess & ACCESS_SYSTEM_SECURITY) ||
                             SecurityDescriptor != nullptr);
      DWORD dirAccess = FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
                        READ_CONTROL | dirExtra |
                        (wantSacl ? ACCESS_SYSTEM_SECURITY : 0);

      handleGuard.Handle = CreateFileW(
          encPath, dirAccess,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      if (handleGuard.Handle != INVALID_HANDLE_VALUE) {
        handleHasSacl = wantSacl;
        handleExtraAccess = dirExtra;
      } else if (SecurityDescriptor != nullptr &&
                 GetLastError() == ERROR_ACCESS_DENIED) {
        // Retry with WRITE_DAC preserved (dropping WRITE_OWNER / SACL first)
        // so ApplySecurityDescriptorToHandle can still apply the caller DACL.
        DWORD dacExtra = callerExtra | WRITE_DAC;
        DWORD dacAccess = FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
                          READ_CONTROL | dacExtra;
        handleGuard.Handle = CreateFileW(
            encPath, dacAccess,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (handleGuard.Handle != INVALID_HANDLE_VALUE) {
          handleHasSacl = false;
          handleExtraAccess = dacExtra;
        } else if (GetLastError() == ERROR_ACCESS_DENIED) {
          const bool retrySacl = have_security_name_privilege() &&
                                 (GrantedAccess & ACCESS_SYSTEM_SECURITY);
          DWORD minAccess = FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
                            READ_CONTROL | callerExtra |
                            (retrySacl ? ACCESS_SYSTEM_SECURITY : 0);
          handleGuard.Handle = CreateFileW(
              encPath, minAccess,
              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
              OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
          if (handleGuard.Handle != INVALID_HANDLE_VALUE) {
            handleHasSacl = retrySacl;
            handleExtraAccess = callerExtra;
          }
        }
      }
      if (handleGuard.Handle == INVALID_HANDLE_VALUE) {
        return CryptWinFspToNtStatus(GetLastError());
      }

      if (SecurityDescriptor != nullptr) {
        if (!ApplySecurityDescriptorToHandle(handleGuard.Handle,
                                             SecurityDescriptor)) {
          DWORD err = GetLastError();
          return CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
        }
      }
    } else {
      DWORD fileAttr = FileAttributes & ~FILE_ATTRIBUTE_DIRECTORY;
      if (fileAttr == 0) {
        fileAttr = FILE_ATTRIBUTE_NORMAL;
      }

      const DWORD callerExtra =
          GrantedAccess & (DELETE | WRITE_DAC | WRITE_OWNER);
      DWORD fileAccess =
          GENERIC_READ | GENERIC_WRITE | READ_CONTROL | callerExtra;
      const bool wantSacl = have_security_name_privilege() &&
                            (GrantedAccess & ACCESS_SYSTEM_SECURITY);
      if (wantSacl) {
        fileAccess |= ACCESS_SYSTEM_SECURITY;
      }

      bool appliedSdOnFallback = false;
      handleGuard.Handle = CreateFileW(
          encPath, fileAccess,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          isNamedStream ? nullptr : &sa, CREATE_NEW,
          fileAttr | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      if (handleGuard.Handle != INVALID_HANDLE_VALUE) {
        handleHasSacl = wantSacl;
        handleExtraAccess = callerExtra;
      } else if (!isNamedStream && SecurityDescriptor != nullptr &&
                 IsOwnerOrPrivilegeError(GetLastError())) {
        // Elevated callers or Session 0 services produce SDs with an Owner SID
        // that unelevated cppcryptfs cannot assign directly on CreateFileW.
        const DWORD fallbackExtra = callerExtra | WRITE_DAC;
        const bool fallbackSacl = have_security_name_privilege();
        DWORD fallbackAccess = GENERIC_READ | GENERIC_WRITE | READ_CONTROL |
                               fallbackExtra |
                               (fallbackSacl ? ACCESS_SYSTEM_SECURITY : 0);
        handleGuard.Handle = CreateFileW(
            encPath, fallbackAccess,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            CREATE_NEW, fileAttr | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (handleGuard.Handle != INVALID_HANDLE_VALUE) {
          appliedSdOnFallback = true;
          handleHasSacl = fallbackSacl;
          handleExtraAccess = fallbackExtra;
        } else if (fallbackSacl &&
                   (GetLastError() == ERROR_ACCESS_DENIED ||
                    GetLastError() == ERROR_PRIVILEGE_NOT_HELD)) {
          fallbackAccess &= ~ACCESS_SYSTEM_SECURITY;
          handleGuard.Handle = CreateFileW(
              encPath, fallbackAccess,
              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
              CREATE_NEW, fileAttr | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
          if (handleGuard.Handle != INVALID_HANDLE_VALUE) {
            appliedSdOnFallback = true;
            handleHasSacl = false;
            handleExtraAccess = fallbackExtra;
          }
        }
      }
      if (handleGuard.Handle == INVALID_HANDLE_VALUE) {
        return CryptWinFspToNtStatus(GetLastError());
      }
      rollback.Active = true;
      handleReadable = true;
      handleWritable = true;

      if (appliedSdOnFallback) {
        if (!ApplySecurityDescriptorToHandle(handleGuard.Handle,
                                             SecurityDescriptor)) {
          DWORD err = GetLastError();
          return CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
        }
      }

      if (!isNamedStream && !actual_encrypted.empty()) {
        const wstring baseEnc = StripDefaultDataStream(encPath);
        if (!write_encrypted_long_name(baseEnc.c_str(), actual_encrypted)) {
          DWORD err = GetLastError();
          return CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
        }
      } else if (implicitBaseFileCreated &&
                 !implicitBaseActualEncrypted.empty()) {
        if (!write_encrypted_long_name(implicitBaseEnc.c_str(),
                                       implicitBaseActualEncrypted)) {
          DWORD err = GetLastError();
          return CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
        }
      }
    }

    ctx.reset(new (nothrow) CryptFileContext());
    if (!ctx) {
      return STATUS_INSUFFICIENT_RESOURCES;
    }

    LPCWSTR correctPath = filePath.CorrectCasePath();
    ctx->PlainPath = correctPath ? correctPath : FileName;
    ctx->IsDirectory = isDir;
    ctx->IsNamedStream = isNamedStream;
    ctx->HandleReadable = handleReadable;
    ctx->HandleWritable = handleWritable;
    ctx->HandleHasSacl = handleHasSacl;
    ctx->HandleExtraAccess = handleExtraAccess;
    ctx->CreatorPid = GetOperationProcessIdSafe();
    ctx->OpenedTime100ns = GetCurrentTime100ns();

    // Transfer handle ownership from handleGuard to ctx + rollback.
    ctx->Handle = handleGuard.Release();
    rollback.Ctx = ctx.get();

    con->m_open_handles.insert(ctx->Handle);
    ctx->HasBackingHandle.store(true, std::memory_order_release);
    if (!isDir) {
      con->m_openfiles.OpenFile(ctx->PlainPath.c_str(), ctx->Handle);
      ctx->OpenFilesTracked = true;
      ctx->OpenFileLock =
          con->m_openfiles.GetOpenFile(ctx->Handle, ctx->PlainPath.c_str());
      if (!ctx->OpenFileLock) {
        return STATUS_INTERNAL_ERROR;
      }
    }

    NTSTATUS status = FillFileInfoFromHandle(
        con, ctx->Handle, ctx->PlainPath.c_str(), isNamedStream, FileInfo);
    if (!NT_SUCCESS(status)) {
      return status;
    }

    if (con->IsCaseInsensitive()) {
      if (!isNamedStream) {
        const wstring cachePath =
            StripDefaultDataStream(ctx->PlainPath.c_str());
        if (isDir) {
          list<wstring> files;
          if (wcscmp(FileName, L"\\") != 0) {
            files.push_front(L"..");
            files.push_front(L".");
          }
          con->m_case_cache.store(cachePath.c_str(), files);
        }
        con->m_case_cache.store(cachePath.c_str());
      } else if (implicitBaseFileCreated && !implicitBasePlain.empty()) {
        con->m_case_cache.store(implicitBasePlain.c_str());
      }
    }

    CopyNormalizedName(con, FileName, ctx->PlainPath.c_str(), FileInfo);
    // Register last so no subsequent throwing operation can leave a dangling
    // pointer in g_OpenContexts.
    RegisterOpenContext(con, ctx.get());
    rollback.Active = false;
    *PFileContext = ctx.release();
    return STATUS_SUCCESS;
  });
}

NTSTATUS WinFspOpen(FSP_FILE_SYSTEM *FileSystem, PWSTR FileName,
                    UINT32 CreateOptions, UINT32 GrantedAccess,
                    PVOID *PFileContext, FSP_FSCTL_FILE_INFO *FileInfo) {
  *PFileContext = nullptr;

  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);

    if (DenyOtherSession(con)) {
      return STATUS_ACCESS_DENIED;
    }
    if (wcschr(FileName, L'*') || wcschr(FileName, L'?') ||
        IsRootStreamPath(FileName)) {
      return STATUS_OBJECT_NAME_INVALID;
    }
    if (rt_is_reverse_config_file(con, FileName) ||
        IsProtectedForwardConfigPath(con, FileName)) {
      return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    FileNameEnc filePath(con, FileName);
    const WCHAR *encPath = static_cast<const WCHAR *>(filePath);
    if (!encPath) {
      DWORD err = GetLastError();
      return CryptWinFspToNtStatus(err ? err : ERROR_PATH_NOT_FOUND);
    }

    DWORD attrs = GetFileAttributesW(encPath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
      return CryptWinFspToNtStatus(GetLastError());
    }

    const bool isNamedStream = IsNamedStreamPath(FileName);
    const bool isDir =
        !isNamedStream && ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0);
    const bool isReadOnlyAttr = (attrs & FILE_ATTRIBUTE_READONLY) != 0;

    // CanDelete is not invoked for FILE_DELETE_ON_CLOSE, so enforce READONLY
    // delete protection here for existing directories, files, and file ADS.
    if ((CreateOptions & FILE_DELETE_ON_CLOSE) != 0) {
      if (con->m_read_only) {
        return STATUS_MEDIA_WRITE_PROTECTED;
      }
      if (isReadOnlyAttr &&
          (!isNamedStream || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0)) {
        return STATUS_CANNOT_DELETE;
      }
    }

    const DWORD callerExtra =
        GrantedAccess & (DELETE | WRITE_DAC | WRITE_OWNER);
    const bool requiredWriteAttrs =
        (GrantedAccess & (FILE_WRITE_ATTRIBUTES | GENERIC_WRITE)) != 0;
    const bool optWriteAttrsForMeta =
        (GrantedAccess & (FILE_WRITE_EA | DELETE)) != 0;
    DWORD baseAccess = FILE_READ_ATTRIBUTES | READ_CONTROL | callerExtra;
    const bool openHasSacl = have_security_name_privilege() &&
                             (GrantedAccess & ACCESS_SYSTEM_SECURITY);
    if (openHasSacl) {
      baseAccess |= ACCESS_SYSTEM_SECURITY;
    }
    if (requiredWriteAttrs) {
      baseAccess |= FILE_WRITE_ATTRIBUTES;
    }

    // Declaration order guarantees reverse destruction order:
    //   1. handleGuard (closes raw handle if not yet transferred to ctx)
    //   2. openRollback (closes ctx->Handle while ctx is still live)
    //   3. ctx (frees CryptFileContext last)
    unique_ptr<CryptFileContext> ctx;

    struct OpenContextRollback {
      CryptContext *Con = nullptr;
      CryptFileContext *Ctx = nullptr;
      ~OpenContextRollback() {
        if (Ctx) {
          CloseBackingHandleLocked(Con, Ctx);
        }
      }
    };
    OpenContextRollback openRollback{con, nullptr};

    BackingHandleGuard handleGuard;
    bool handleReadable = false;
    bool handleWritable = false;

    auto isFallbackErr = [](DWORD err) {
      return err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION ||
             err == ERROR_WRITE_PROTECT;
    };

    auto openWithOptWriteAttrs = [&](DWORD access, bool tryWriteAttrs) -> HANDLE {
      DWORD firstAccess =
          tryWriteAttrs ? (access | FILE_WRITE_ATTRIBUTES) : access;
      HANDLE h = CreateFileW(
          encPath, firstAccess,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      if (h == INVALID_HANDLE_VALUE && tryWriteAttrs && !requiredWriteAttrs &&
          (firstAccess != access) && isFallbackErr(GetLastError())) {
        h = CreateFileW(
            encPath, access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      }
      return h;
    };

    if (isDir) {
      const bool tryDirWriteAttrs =
          optWriteAttrsForMeta || (!con->m_read_only && !isReadOnlyAttr);
      handleGuard.Handle = openWithOptWriteAttrs(baseAccess, tryDirWriteAttrs);
    } else {
      const bool callerWantsWrite =
          (GrantedAccess &
           (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE)) != 0;
      const bool callerWantsRead =
          (GrantedAccess &
           (FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ | GENERIC_EXECUTE)) !=
          0;
      const bool callerHasDelete = (GrantedAccess & DELETE) != 0;
      const bool tryWrite =
          !con->m_read_only && (callerWantsWrite || !isReadOnlyAttr);

      // Opportunistically try RW -> minimal RW -> R -> metadata-only so
      // WinFsp's shared FCB cache and FILE_SUPERSEDE on read-only files work
      // without breaking DACLs that deny FILE_WRITE_ATTRIBUTES,
      // FILE_APPEND_DATA, or FILE_READ_DATA.
      if (tryWrite) {
        const DWORD fullRwAccess = baseAccess | FILE_READ_DATA |
                                   FILE_WRITE_DATA | FILE_APPEND_DATA |
                                   FILE_WRITE_ATTRIBUTES;
        handleGuard.Handle = CreateFileW(
            encPath, fullRwAccess,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (handleGuard.Handle == INVALID_HANDLE_VALUE &&
            isFallbackErr(GetLastError())) {
          DWORD minRwAccess = baseAccess | FILE_READ_DATA | FILE_WRITE_DATA;
          if (GrantedAccess & (FILE_APPEND_DATA | GENERIC_WRITE)) {
            minRwAccess |= FILE_APPEND_DATA;
          }
          if (minRwAccess != fullRwAccess) {
            handleGuard.Handle = CreateFileW(
                encPath, minRwAccess,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
          }
        }
        if (handleGuard.Handle != INVALID_HANDLE_VALUE) {
          handleReadable = true;
          handleWritable = true;
        } else if (isFallbackErr(GetLastError()) &&
                   (!callerWantsWrite || (isReadOnlyAttr && callerHasDelete))) {
          handleGuard.Handle = openWithOptWriteAttrs(
              baseAccess | FILE_READ_DATA, optWriteAttrsForMeta);
          if (handleGuard.Handle != INVALID_HANDLE_VALUE) {
            handleReadable = true;
          }
        }
      } else {
        handleGuard.Handle = openWithOptWriteAttrs(baseAccess | FILE_READ_DATA,
                                                   optWriteAttrsForMeta);
        if (handleGuard.Handle != INVALID_HANDLE_VALUE) {
          handleReadable = true;
        }
      }

      if (handleGuard.Handle == INVALID_HANDLE_VALUE && !callerWantsRead &&
          !callerWantsWrite && isFallbackErr(GetLastError())) {
        handleGuard.Handle =
            openWithOptWriteAttrs(baseAccess, optWriteAttrsForMeta);
      }
    }

    if (handleGuard.Handle == INVALID_HANDLE_VALUE) {
      return CryptWinFspToNtStatus(GetLastError());
    }

    ctx.reset(new (nothrow) CryptFileContext());
    if (!ctx) {
      return STATUS_INSUFFICIENT_RESOURCES;
    }

    LPCWSTR correctPath = filePath.CorrectCasePath();
    ctx->PlainPath = correctPath ? correctPath : FileName;
    ctx->IsDirectory = isDir;
    ctx->IsNamedStream = isNamedStream;
    ctx->HandleReadable = handleReadable;
    ctx->HandleWritable = handleWritable;
    ctx->HandleHasSacl = openHasSacl;
    ctx->HandleExtraAccess = callerExtra;
    ctx->CreatorPid = GetOperationProcessIdSafe();
    ctx->OpenedTime100ns = GetCurrentTime100ns();

    ctx->Handle = handleGuard.Release();
    openRollback.Ctx = ctx.get();

    con->m_open_handles.insert(ctx->Handle);
    ctx->HasBackingHandle.store(true, std::memory_order_release);
    if (!isDir) {
      con->m_openfiles.OpenFile(ctx->PlainPath.c_str(), ctx->Handle);
      ctx->OpenFilesTracked = true;
      ctx->OpenFileLock =
          con->m_openfiles.GetOpenFile(ctx->Handle, ctx->PlainPath.c_str());
      if (!ctx->OpenFileLock) {
        return STATUS_INTERNAL_ERROR;
      }
    }

    NTSTATUS status = FillFileInfoFromHandle(
        con, ctx->Handle, ctx->PlainPath.c_str(), isNamedStream, FileInfo);
    if (!NT_SUCCESS(status)) {
      return status;
    }

    CopyNormalizedName(con, FileName, ctx->PlainPath.c_str(), FileInfo);
    RegisterOpenContext(con, ctx.get());
    openRollback.Ctx = nullptr;
    *PFileContext = ctx.release();
    return STATUS_SUCCESS;
  });
}

NTSTATUS WinFspOverwrite(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                         UINT32 FileAttributes, BOOLEAN ReplaceFileAttributes,
                         UINT64 AllocationSize,
                         FSP_FSCTL_FILE_INFO *FileInfo) {
  UNREFERENCED_PARAMETER(AllocationSize);

  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    if (con->m_read_only) {
      return STATUS_MEDIA_WRITE_PROTECTED;
    }

    auto *ctx = static_cast<CryptFileContext *>(FileContext0);
    if (ctx->IsDirectory) {
      return STATUS_INVALID_PARAMETER;
    }
    // Acquire HandleLock exclusively so we can promote a reopened writable
    // handle into ctx->Handle when superseding a read-only file.
    ScopedSrwExclusive hlock(&ctx->HandleLock);
    if (ctx->Handle == INVALID_HANDLE_VALUE) {
      return STATUS_INVALID_HANDLE;
    }

    FILE_ATTRIBUTE_TAG_INFO curAttrInfo = {};
    if (!GetFileInformationByHandleEx(ctx->Handle, FileAttributeTagInfo,
                                      &curAttrInfo, sizeof(curAttrInfo))) {
      return CryptWinFspToNtStatus(GetLastError());
    }

    DWORD finalAttrs = curAttrInfo.FileAttributes;
    if (!ctx->IsNamedStream) {
      if (ReplaceFileAttributes) {
        finalAttrs = (FileAttributes & ~FILE_ATTRIBUTE_DIRECTORY) |
                     FILE_ATTRIBUTE_ARCHIVE;
      } else {
        finalAttrs = ((curAttrInfo.FileAttributes | FileAttributes) &
                      ~FILE_ATTRIBUTE_DIRECTORY) |
                     FILE_ATTRIBUTE_ARCHIVE;
      }
      if (finalAttrs != FILE_ATTRIBUTE_NORMAL) {
        finalAttrs &= ~FILE_ATTRIBUTE_NORMAL;
      }
    }

    bool clearedReadOnlyForTruncate = false;
    if (!ctx->HandleWritable && ReplaceFileAttributes &&
        (curAttrInfo.FileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
      DWORD tempAttrs = curAttrInfo.FileAttributes & ~FILE_ATTRIBUTE_READONLY;
      if (tempAttrs == 0) {
        tempAttrs = FILE_ATTRIBUTE_NORMAL;
      }
      FILE_BASIC_INFO tempInfo = {};
      tempInfo.FileAttributes = tempAttrs;
      if (!SetFileInformationByHandle(ctx->Handle, FileBasicInfo, &tempInfo,
                                      sizeof(tempInfo))) {
        return CryptWinFspToNtStatus(GetLastError());
      }
      clearedReadOnlyForTruncate = true;
    }

    wstring plainPath = CopyPlainPath(ctx);
    BackingHandleGuard promotedGuard;
    HANDLE truncateHandle = ctx->Handle;
    bool promotedHasSacl = false;
    DWORD promotedExtraAccess = ctx->HandleExtraAccess;
    if (!ctx->HandleWritable) {
      const DWORD basePromote = GENERIC_READ | GENERIC_WRITE |
                                FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
                                READ_CONTROL;
      const DWORD extraBits = ctx->HandleExtraAccess;
      const DWORD saclBit = ctx->HandleHasSacl ? ACCESS_SYSTEM_SECURITY : 0;

      promotedGuard.Handle = ReOpenFile(
          ctx->Handle, basePromote | extraBits | saclBit,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          FILE_FLAG_BACKUP_SEMANTICS);
      if (promotedGuard.Handle != INVALID_HANDLE_VALUE) {
        promotedHasSacl = (saclBit != 0);
        promotedExtraAccess = extraBits;
      } else if (saclBit != 0) {
        // Drop only SACL first so WRITE_DAC / WRITE_OWNER / DELETE remain.
        promotedGuard.Handle = ReOpenFile(
            ctx->Handle, basePromote | extraBits,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS);
        if (promotedGuard.Handle != INVALID_HANDLE_VALUE) {
          promotedHasSacl = false;
          promotedExtraAccess = extraBits;
        }
      }
      if (promotedGuard.Handle == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (clearedReadOnlyForTruncate) {
          FILE_BASIC_INFO restoreInfo = {};
          restoreInfo.FileAttributes = curAttrInfo.FileAttributes;
          SetFileInformationByHandle(ctx->Handle, FileBasicInfo, &restoreInfo,
                                     sizeof(restoreInfo));
        }
        return CryptWinFspToNtStatus(err);
      }
      truncateHandle = promotedGuard.Handle;
    }

    NTSTATUS truncStatus = STATUS_SUCCESS;
    {
      unique_ptr<CryptFile> file(CryptFile::NewInstance(con));
      if (!file || !file->Associate(con, truncateHandle, plainPath.c_str(),
                                    true, ctx->OpenFileLock)) {
        truncStatus = STATUS_ACCESS_DENIED;
      } else if (!file->SetEndOfFile(0)) {
        DWORD err = GetLastError();
        truncStatus = CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
      }
    }

    if (!NT_SUCCESS(truncStatus)) {
      if (clearedReadOnlyForTruncate) {
        FILE_BASIC_INFO restoreInfo = {};
        restoreInfo.FileAttributes = curAttrInfo.FileAttributes;
        SetFileInformationByHandle(ctx->Handle, FileBasicInfo, &restoreInfo,
                                   sizeof(restoreInfo));
      }
      return truncStatus;
    }

    // Promote the reopened writable handle into ctx->Handle so subsequent Write
    // and SetFileSize calls succeed even if finalAttrs retains READONLY.
    if (promotedGuard.Handle != INVALID_HANDLE_VALUE) {
      HANDLE newHandle = promotedGuard.Handle;
      con->m_open_handles.insert(newHandle);
      HANDLE oldHandle = ctx->Handle;
      BackingHandleGuard oldHandleGuard(oldHandle);
      ctx->Handle = promotedGuard.Release();
      ctx->HandleReadable = true;
      ctx->HandleWritable = true;
      ctx->HandleHasSacl = promotedHasSacl;
      ctx->HandleExtraAccess = promotedExtraAccess;
      con->m_open_handles.erase(oldHandle);
      if (ctx->OpenFilesTracked) {
        con->m_openfiles.OpenFile(plainPath.c_str(), newHandle);
        con->m_openfiles.CloseFile(plainPath.c_str(), oldHandle);
      }
    }

    // Native NTFS removes alternate data streams when overwriting the main
    // stream.
    if (!ctx->IsNamedStream) {
      DeleteNamedStreamsOnBackingFile(ctx->Handle);
    }

    if (!ctx->IsNamedStream || clearedReadOnlyForTruncate) {
      FILE_BASIC_INFO basicInfo = {};
      basicInfo.FileAttributes =
          ctx->IsNamedStream ? curAttrInfo.FileAttributes : finalAttrs;
      if (!SetFileInformationByHandle(ctx->Handle, FileBasicInfo, &basicInfo,
                                      sizeof(basicInfo))) {
        return CryptWinFspToNtStatus(GetLastError());
      }
    }

    return FillFileInfoFromHandle(con, ctx->Handle, plainPath.c_str(),
                                  ctx->IsNamedStream, FileInfo);
  });
}

VOID WinFspCleanup(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                   PWSTR FileName, ULONG Flags) {
  RunWinFspVoidCallback([&]() {
    CryptContext *con = GetCryptContext(FileSystem);
    auto *ctx = static_cast<CryptFileContext *>(FileContext0);

    if (Flags & FspCleanupDelete) {
      if (con->m_read_only) {
        return;
      }

      wstring plainPath = CopyPlainPath(ctx);
      const WCHAR *targetPath =
          (FileName && FileName[0] != L'\0') ? FileName : plainPath.c_str();
      if (IsProtectedForwardConfigPath(con, targetPath)) {
        return;
      }

      {
        ScopedSrwExclusive hlock(&ctx->HandleLock);
        CloseBackingHandleLocked(con, ctx);
      }

      FileNameEnc filePath(con, targetPath);
      const WCHAR *encPath = static_cast<const WCHAR *>(filePath);
      if (!encPath) {
        return;
      }

      const wstring baseEnc = StripDefaultDataStream(encPath);
      const wstring cachePath =
          StripDefaultDataStream(filePath.CorrectCasePath());

      if (ctx->IsDirectory) {
        // Check emptiness before clearing READONLY so a failed delete on a
        // non-empty READONLY directory never strips its READONLY attribute.
        if (can_delete_directory(baseEnc.c_str(), FALSE, con)) {
          DWORD origAttr = GetFileAttributesW(baseEnc.c_str());
          bool isRo = (origAttr != INVALID_FILE_ATTRIBUTES &&
                       (origAttr & FILE_ATTRIBUTE_READONLY) != 0);
          bool clearedRo = false;
          if (isRo) {
            DWORD cleared = origAttr & ~FILE_ATTRIBUTE_READONLY;
            clearedRo = SetFileAttributesW(
                            baseEnc.c_str(),
                            cleared ? cleared : FILE_ATTRIBUTE_NORMAL) != FALSE;
          }
          // Skip delete_directory if READONLY could not be cleared; otherwise
          // delete_directory would delete gocryptfs.diriv before RemoveDirectory
          // inevitably fails with ERROR_ACCESS_DENIED.
          if (!isRo || clearedRo) {
            if (delete_directory(con, baseEnc.c_str())) {
              if (con->IsCaseInsensitive()) {
                con->m_case_cache.purge(cachePath.c_str());
                con->m_case_cache.remove(cachePath.c_str());
              }
            } else if (clearedRo) {
              SetFileAttributesW(baseEnc.c_str(), origAttr);
            }
          }
        }
      } else if (ctx->IsNamedStream) {
        DeleteFileW(encPath);
      } else {
        DWORD origAttr = GetFileAttributesW(baseEnc.c_str());
        bool isRo = (origAttr != INVALID_FILE_ATTRIBUTES &&
                     (origAttr & FILE_ATTRIBUTE_READONLY) != 0);
        bool clearedRo = false;
        if (isRo) {
          DWORD cleared = origAttr & ~FILE_ATTRIBUTE_READONLY;
          clearedRo = SetFileAttributesW(
                          baseEnc.c_str(),
                          cleared ? cleared : FILE_ATTRIBUTE_NORMAL) != FALSE;
        }
        if (!isRo || clearedRo) {
          if (delete_file(con, baseEnc.c_str())) {
            if (con->IsCaseInsensitive()) {
              con->m_case_cache.remove(cachePath.c_str());
            }
          } else if (clearedRo) {
            SetFileAttributesW(baseEnc.c_str(), origAttr);
          }
        }
      }
    }
  });
}

VOID WinFspClose(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0) {
  RunWinFspVoidCallback([&]() {
    CryptContext *con = GetCryptContext(FileSystem);
    auto *ctx = static_cast<CryptFileContext *>(FileContext0);

    UnregisterOpenContext(con, ctx);

    {
      ScopedSrwExclusive hlock(&ctx->HandleLock);
      CloseBackingHandleLocked(con, ctx);
    }

    FspFileSystemDeleteDirectoryBuffer(&ctx->DirBuffer);
    delete ctx;
  });
}

NTSTATUS WinFspRead(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                    PVOID Buffer, UINT64 Offset, ULONG Length,
                    PULONG PBytesTransferred) {
  *PBytesTransferred = 0;

  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    auto *ctx = static_cast<CryptFileContext *>(FileContext0);

    if (ctx->IsDirectory) {
      return STATUS_INVALID_DEVICE_REQUEST;
    }

    const UINT64 maxPlain = MaxPlaintextFileSize(con);
    if (Offset >= maxPlain) {
      return (Length > 0) ? STATUS_END_OF_FILE : STATUS_SUCCESS;
    }
    if (Length > maxPlain - Offset) {
      Length = static_cast<ULONG>(maxPlain - Offset);
    }

    ScopedSrwShared hlock(&ctx->HandleLock);
    if (ctx->Handle == INVALID_HANDLE_VALUE) {
      return STATUS_INVALID_HANDLE;
    }

    HANDLE readHandle = ctx->Handle;
    BackingHandleGuard transientGuard;
    if (!ctx->HandleReadable) {
      transientGuard.Handle = ReOpenFile(
          ctx->Handle, GENERIC_READ,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          FILE_FLAG_BACKUP_SEMANTICS);
      if (transientGuard.Handle == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_ACCESS_DENIED) {
        transientGuard.Handle = ReOpenFile(
            ctx->Handle, FILE_READ_DATA | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS);
      }
      if (transientGuard.Handle == INVALID_HANDLE_VALUE) {
        return CryptWinFspToNtStatus(GetLastError());
      }
      readHandle = transientGuard.Handle;
    }

    wstring plainPath = CopyPlainPath(ctx);
    NTSTATUS status = STATUS_SUCCESS;
    DWORD bytesRead = 0;
    {
      unique_ptr<CryptFile> file(CryptFile::NewInstance(con));
      if (!file || !file->Associate(con, readHandle, plainPath.c_str(), false,
                                    ctx->OpenFileLock)) {
        status = STATUS_ACCESS_DENIED;
      } else if (!file->Read(static_cast<unsigned char *>(Buffer), Length,
                             &bytesRead, static_cast<LONGLONG>(Offset))) {
        DWORD err = GetLastError();
        status = CryptWinFspToNtStatus(err ? err : ERROR_READ_FAULT);
      }
    }

    if (!NT_SUCCESS(status)) {
      return status;
    }

    *PBytesTransferred = bytesRead;
    if (bytesRead == 0 && Length > 0) {
      return STATUS_END_OF_FILE;
    }
    return STATUS_SUCCESS;
  });
}

NTSTATUS WinFspWrite(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                     PVOID Buffer, UINT64 Offset, ULONG Length,
                     BOOLEAN WriteToEndOfFile, BOOLEAN ConstrainedIo,
                     PULONG PBytesTransferred,
                     FSP_FSCTL_FILE_INFO *FileInfo) {
  *PBytesTransferred = 0;

  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    auto *ctx = static_cast<CryptFileContext *>(FileContext0);

    if (con->m_read_only) {
      return STATUS_MEDIA_WRITE_PROTECTED;
    }
    if (ctx->IsDirectory) {
      return STATUS_INVALID_DEVICE_REQUEST;
    }

    const UINT64 maxPlain = MaxPlaintextFileSize(con);
    bool constrainedBeyondMax = false;
    if (!WriteToEndOfFile) {
      if (ConstrainedIo) {
        if (Offset >= maxPlain) {
          constrainedBeyondMax = true;
        } else if (static_cast<UINT64>(Length) > maxPlain - Offset) {
          Length = static_cast<ULONG>(maxPlain - Offset);
        }
      } else if (Offset > maxPlain ||
                 static_cast<UINT64>(Length) > maxPlain - Offset) {
        return STATUS_FILE_TOO_LARGE;
      }
    }

    ScopedSrwShared hlock(&ctx->HandleLock);
    if (ctx->Handle == INVALID_HANDLE_VALUE) {
      return STATUS_INVALID_HANDLE;
    }

    wstring plainPath = CopyPlainPath(ctx);

    if (constrainedBeyondMax || (ConstrainedIo && WriteToEndOfFile) ||
        Length == 0) {
      return FillFileInfoFromHandle(con, ctx->Handle, plainPath.c_str(),
                                    ctx->IsNamedStream, FileInfo);
    }

    if (WriteToEndOfFile && !ConstrainedIo) {
      LARGE_INTEGER rawSize = {};
      if (GetFileSizeEx(ctx->Handle, &rawSize)) {
        UINT64 curPlain = 0;
        if (rawSize.QuadPart > 0) {
          LARGE_INTEGER plainLi = rawSize;
          if (adjust_file_size_down(
                  plainLi, con->GetConfig()->GetCipherBlockOverhead())) {
            curPlain = static_cast<UINT64>(plainLi.QuadPart);
          }
        }
        if (curPlain > maxPlain ||
            static_cast<UINT64>(Length) > maxPlain - curPlain) {
          return STATUS_FILE_TOO_LARGE;
        }
      }
    }

    HANDLE writeHandle = ctx->Handle;
    BackingHandleGuard transientGuard;
    if (!ctx->HandleWritable) {
      transientGuard.Handle = ReOpenFile(
          ctx->Handle, GENERIC_READ | GENERIC_WRITE,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          FILE_FLAG_BACKUP_SEMANTICS);
      if (transientGuard.Handle == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_ACCESS_DENIED) {
        transientGuard.Handle = ReOpenFile(
            ctx->Handle, FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS);
      }
      if (transientGuard.Handle == INVALID_HANDLE_VALUE) {
        return CryptWinFspToNtStatus(GetLastError());
      }
      writeHandle = transientGuard.Handle;
    }

    NTSTATUS status = STATUS_SUCCESS;
    {
      unique_ptr<CryptFile> file(CryptFile::NewInstance(con));
      if (!file || !file->Associate(con, writeHandle, plainPath.c_str(), true,
                                    ctx->OpenFileLock)) {
        status = STATUS_ACCESS_DENIED;
      } else {
        DWORD written = 0;
        if (!file->Write(static_cast<const unsigned char *>(Buffer), Length,
                         &written, static_cast<LONGLONG>(Offset),
                         WriteToEndOfFile ? TRUE : FALSE,
                         ConstrainedIo ? TRUE : FALSE)) {
          DWORD err = GetLastError();
          status = CryptWinFspToNtStatus(err ? err : ERROR_WRITE_FAULT);
        } else {
          *PBytesTransferred = written;
        }
      }
    }

    if (!NT_SUCCESS(status)) {
      return status;
    }

    return FillFileInfoFromHandle(con, ctx->Handle, plainPath.c_str(),
                                  ctx->IsNamedStream, FileInfo);
  });
}

NTSTATUS WinFspFlush(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                     FSP_FSCTL_FILE_INFO *FileInfo) {
  if (FileContext0 == nullptr) {
    return STATUS_SUCCESS;
  }

  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    auto *ctx = static_cast<CryptFileContext *>(FileContext0);

    ScopedSrwShared hlock(&ctx->HandleLock);
    if (ctx->Handle == INVALID_HANDLE_VALUE) {
      return STATUS_SUCCESS;
    }

    if (!con->m_read_only && !ctx->IsDirectory) {
      if (ctx->HandleWritable) {
        if (!FlushFileBuffers(ctx->Handle)) {
          return CryptWinFspToNtStatus(GetLastError());
        }
      } else {
        // Shared-FCB writes may have used transient writable handles on a
        // read-only FileContext; reopen briefly to flush dirty backing buffers.
        BackingHandleGuard flushGuard(ReOpenFile(
            ctx->Handle, FILE_WRITE_DATA,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS));
        if (flushGuard.Handle != INVALID_HANDLE_VALUE) {
          if (!FlushFileBuffers(flushGuard.Handle)) {
            return CryptWinFspToNtStatus(GetLastError());
          }
        }
      }
    }

    wstring plainPath = CopyPlainPath(ctx);
    return FillFileInfoFromHandle(con, ctx->Handle, plainPath.c_str(),
                                  ctx->IsNamedStream, FileInfo);
  });
}

NTSTATUS WinFspGetFileInfo(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                           FSP_FSCTL_FILE_INFO *FileInfo) {
  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    auto *ctx = static_cast<CryptFileContext *>(FileContext0);

    ScopedSrwShared hlock(&ctx->HandleLock);
    if (ctx->Handle == INVALID_HANDLE_VALUE) {
      return STATUS_INVALID_HANDLE;
    }

    wstring plainPath = CopyPlainPath(ctx);
    return FillFileInfoFromHandle(con, ctx->Handle, plainPath.c_str(),
                                  ctx->IsNamedStream, FileInfo);
  });
}

NTSTATUS WinFspSetBasicInfo(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                            UINT32 FileAttributes, UINT64 CreationTime,
                            UINT64 LastAccessTime, UINT64 LastWriteTime,
                            UINT64 ChangeTime,
                            FSP_FSCTL_FILE_INFO *FileInfo) {
  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    if (con->m_read_only) {
      return STATUS_MEDIA_WRITE_PROTECTED;
    }

    auto *ctx = static_cast<CryptFileContext *>(FileContext0);
    ScopedSrwShared hlock(&ctx->HandleLock);
    if (ctx->Handle == INVALID_HANDLE_VALUE) {
      return STATUS_INVALID_HANDLE;
    }

    FILE_BASIC_INFO basicInfo = {};
    if (FileAttributes == INVALID_FILE_ATTRIBUTES) {
      basicInfo.FileAttributes = 0;
    } else if (FileAttributes == 0) {
      basicInfo.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    } else {
      basicInfo.FileAttributes = FileAttributes;
    }
    basicInfo.CreationTime.QuadPart = static_cast<LONGLONG>(CreationTime);
    basicInfo.LastAccessTime.QuadPart = static_cast<LONGLONG>(LastAccessTime);
    basicInfo.LastWriteTime.QuadPart = static_cast<LONGLONG>(LastWriteTime);
    basicInfo.ChangeTime.QuadPart = static_cast<LONGLONG>(ChangeTime);

    if (!SetFileInformationByHandle(ctx->Handle, FileBasicInfo, &basicInfo,
                                    sizeof(basicInfo))) {
      return CryptWinFspToNtStatus(GetLastError());
    }

    wstring plainPath = CopyPlainPath(ctx);
    return FillFileInfoFromHandle(con, ctx->Handle, plainPath.c_str(),
                                  ctx->IsNamedStream, FileInfo);
  });
}

NTSTATUS WinFspSetFileSize(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                           UINT64 NewSize, BOOLEAN SetAllocationSize,
                           FSP_FSCTL_FILE_INFO *FileInfo) {
  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    if (con->m_read_only) {
      return STATUS_MEDIA_WRITE_PROTECTED;
    }
    if (NewSize > static_cast<UINT64>(LLONG_MAX)) {
      return STATUS_INVALID_PARAMETER;
    }
    if (!SetAllocationSize && NewSize > MaxPlaintextFileSize(con)) {
      return STATUS_FILE_TOO_LARGE;
    }

    auto *ctx = static_cast<CryptFileContext *>(FileContext0);
    if (ctx->IsDirectory) {
      return STATUS_INVALID_PARAMETER;
    }
    ScopedSrwShared hlock(&ctx->HandleLock);
    if (ctx->Handle == INVALID_HANDLE_VALUE) {
      return STATUS_INVALID_HANDLE;
    }

    wstring plainPath = CopyPlainPath(ctx);

    // WinFsp FSD holds the FCB resource exclusively across SetFileSize, so no
    // concurrent Write/SetFileSize can race on the same FCB between this query
    // and SetEndOfFile below.
    bool needSetEof = true;
    if (SetAllocationSize) {
      FSP_FSCTL_FILE_INFO curInfo = {};
      NTSTATUS qst = FillFileInfoFromHandle(
          con, ctx->Handle, plainPath.c_str(), ctx->IsNamedStream, &curInfo);
      if (!NT_SUCCESS(qst)) {
        return qst;
      }
      needSetEof = (NewSize < curInfo.FileSize);
    }

    if (needSetEof) {
      HANDLE sizeHandle = ctx->Handle;
      BackingHandleGuard transientGuard;
      if (!ctx->HandleWritable) {
        transientGuard.Handle = ReOpenFile(
            ctx->Handle, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS);
        if (transientGuard.Handle == INVALID_HANDLE_VALUE &&
            GetLastError() == ERROR_ACCESS_DENIED) {
          transientGuard.Handle = ReOpenFile(
              ctx->Handle,
              FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES,
              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
              FILE_FLAG_BACKUP_SEMANTICS);
        }
        if (transientGuard.Handle == INVALID_HANDLE_VALUE) {
          return CryptWinFspToNtStatus(GetLastError());
        }
        sizeHandle = transientGuard.Handle;
      }

      NTSTATUS status = STATUS_SUCCESS;
      {
        unique_ptr<CryptFile> file(CryptFile::NewInstance(con));
        if (!file || !file->Associate(con, sizeHandle, plainPath.c_str(), true,
                                      ctx->OpenFileLock)) {
          status = STATUS_ACCESS_DENIED;
        } else if (!file->SetEndOfFile(static_cast<LONGLONG>(NewSize))) {
          DWORD err = GetLastError();
          status = CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
        }
      }

      if (!NT_SUCCESS(status)) {
        return status;
      }
    }

    return FillFileInfoFromHandle(con, ctx->Handle, plainPath.c_str(),
                                  ctx->IsNamedStream, FileInfo);
  });
}

NTSTATUS WinFspCanDelete(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                         PWSTR FileName) {
  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    if (con->m_read_only) {
      return STATUS_MEDIA_WRITE_PROTECTED;
    }
    if (IsRootStreamPath(FileName)) {
      return STATUS_OBJECT_NAME_INVALID;
    }
    if (IsProtectedForwardConfigPath(con, FileName)) {
      return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    auto *ctx = static_cast<CryptFileContext *>(FileContext0);
    FileNameEnc filePath(con, FileName);
    const WCHAR *encPath = static_cast<const WCHAR *>(filePath);
    if (!encPath) {
      DWORD err = GetLastError();
      return CryptWinFspToNtStatus(err ? err : ERROR_FILE_NOT_FOUND);
    }

    // Enforce READONLY delete protection for directories, files, and named
    // streams on regular files (even within FileInfoTimeout cache windows).
    DWORD attr = GetFileAttributesW(encPath);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY) &&
        (!ctx->IsNamedStream || !(attr & FILE_ATTRIBUTE_DIRECTORY))) {
      return STATUS_CANNOT_DELETE;
    }

    if (ctx->IsDirectory) {
      if (!can_delete_directory(encPath, FALSE, con)) {
        DWORD err = GetLastError();
        return CryptWinFspToNtStatus(err ? err : ERROR_DIR_NOT_EMPTY);
      }
    } else {
      if (!can_delete_file(encPath)) {
        DWORD err = GetLastError();
        return CryptWinFspToNtStatus(err ? err : ERROR_ACCESS_DENIED);
      }
    }

    return STATUS_SUCCESS;
  });
}

int WINAPI StoreRenameStreamCallback(PWIN32_FIND_STREAM_DATA pfdata,
                                     LPCWSTR encrypted_name,
                                     unordered_map<wstring, wstring> *pmap) {
  pmap->insert(make_pair(encrypted_name, pfdata->cStreamName));
  return 0;
}

bool ExtractStreamRenameTarget(LPCWSTR encPath, wstring &outTarget) {
  const WCHAR *lastSlash = wcsrchr(encPath, L'\\');
  const WCHAR *streamColon = wcschr(lastSlash ? lastSlash + 1 : encPath, L':');
  if (!streamColon) {
    return false;
  }
  outTarget = streamColon;
  static constexpr WCHAR kDataSuffix[] = L":$DATA";
  constexpr size_t kDataSuffixLen = 6;
  if (outTarget.size() > kDataSuffixLen &&
      _wcsicmp(outTarget.c_str() + outTarget.size() - kDataSuffixLen,
               kDataSuffix) == 0) {
    outTarget.resize(outTarget.size() - kDataSuffixLen);
  }
  return outTarget.size() > 1;
}

BOOL RenameHandleByInfo(HANDLE handle, const wstring &target,
                        BOOLEAN replaceIfExists) {
  const size_t newLen = target.size();
  const DWORD bufferSize =
      static_cast<DWORD>(sizeof(FILE_RENAME_INFO) + newLen * sizeof(WCHAR));
  auto *renameInfo = static_cast<PFILE_RENAME_INFO>(malloc(bufferSize));
  if (!renameInfo) {
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return FALSE;
  }
  ZeroMemory(renameInfo, bufferSize);

  renameInfo->ReplaceIfExists = replaceIfExists ? TRUE : FALSE;
  renameInfo->RootDirectory = nullptr;
  renameInfo->FileNameLength = static_cast<DWORD>(newLen * sizeof(WCHAR));
  wcscpy_s(renameInfo->FileName, newLen + 1, target.c_str());

  BOOL ok = SetFileInformationByHandle(handle, FileRenameInfo, renameInfo,
                                       bufferSize);
  DWORD err = ok ? ERROR_SUCCESS : GetLastError();
  free(renameInfo);
  if (!ok) {
    SetLastError(err);
  }
  return ok;
}

NTSTATUS WinFspRenameInternal(CryptContext *con, CryptFileContext *ctx,
                              HANDLE handle, LPCWSTR FileName,
                              LPCWSTR NewFileName, BOOLEAN ReplaceIfExists,
                              bool &needRepair, bool repairName,
                              wstring *capturedOldEnc,
                              wstring *outNewCorrectPath) {
  needRepair = false;

  const bool isStreamRename =
      ctx->IsNamedStream || IsNamedStreamPath(FileName);

  string actual_encrypted;
  FileNameEnc filePath(con, FileName);
  FileNameEnc newFilePath(con, NewFileName,
                          isStreamRename ? nullptr : &actual_encrypted,
                          repairName);

  const WCHAR *oldPath = static_cast<const WCHAR *>(filePath);
  if (!oldPath) {
    DWORD err = GetLastError();
    return CryptWinFspToNtStatus(err ? err : ERROR_PATH_NOT_FOUND);
  }
  const WCHAR *newPath = static_cast<const WCHAR *>(newFilePath);
  if (!newPath) {
    DWORD err = GetLastError();
    return CryptWinFspToNtStatus(err ? err : ERROR_PATH_NOT_FOUND);
  }

  if (!repairName && capturedOldEnc != nullptr) {
    *capturedOldEnc = StripDefaultDataStream(oldPath);
  }

  wstring renameTarget;
  if (isStreamRename) {
    // Reject cross-file stream renames: NTFS FileRenameInfo on a stream handle
    // can only rename the stream within the same host file.
    wstring oldBase, newBase;
    if (get_file_stream(FileName, &oldBase, nullptr) &&
        get_file_stream(NewFileName, &newBase, nullptr) &&
        !PathsMatchForRename(con, oldBase, newBase)) {
      return STATUS_INVALID_PARAMETER;
    }
    if (!ExtractStreamRenameTarget(newPath, renameTarget)) {
      return STATUS_INVALID_PARAMETER;
    }
  } else {
    renameTarget = StripDefaultDataStream(newPath);
  }

  if (!RenameHandleByInfo(handle, renameTarget, ReplaceIfExists)) {
    return CryptWinFspToNtStatus(GetLastError());
  }

  if (!isStreamRename) {
    const wstring oldBaseEnc = StripDefaultDataStream(oldPath);
    const wstring newBaseEnc = StripDefaultDataStream(newPath);
    const wstring oldCachePath =
        StripDefaultDataStream(filePath.CorrectCasePath());
    const wstring newCachePath =
        StripDefaultDataStream(newFilePath.CorrectCasePath());
    const wstring cleanNewPlain = StripDefaultDataStream(NewFileName);

    if (wcscmp(oldBaseEnc.c_str(), newBaseEnc.c_str()) != 0) {
      if (!actual_encrypted.empty()) {
        if (!write_encrypted_long_name(newBaseEnc.c_str(), actual_encrypted)) {
          DWORD err = GetLastError();
          // Roll back the on-disk rename so disk and cache stay consistent.
          RenameHandleByInfo(handle, oldBaseEnc, FALSE);
          return CryptWinFspToNtStatus(err ? err : ERROR_WRITE_FAULT);
        }
      }
      if (!delete_file(con, oldBaseEnc.c_str(), true)) {
        DbgPrint(L"WinFspRenameInternal: failed to remove old longname "
                 L"sidecar for %s (err=%u)\n",
                 oldBaseEnc.c_str(), GetLastError());
      }
    }

    if (con->IsCaseInsensitive() && !repairName && newFilePath.FileExisted()) {
      wstring existingName;
      wstring newName;
      if (get_dir_and_file_from_path(newCachePath.c_str(), nullptr,
                                     &existingName) &&
          get_dir_and_file_from_path(cleanNewPlain.c_str(), nullptr,
                                     &newName)) {
        if (wcscmp(existingName.c_str(), newName.c_str()) != 0) {
          needRepair = true;
        }
      }
    }

    if (con->IsCaseInsensitive()) {
      con->m_case_cache.remove(oldCachePath.c_str());
      con->m_case_cache.store(newCachePath.c_str());
      if (ctx->IsDirectory) {
        con->m_case_cache.rename(oldCachePath.c_str(), newCachePath.c_str());
      }
    }
  } else {
    // Handle case-only ADS renames (\f:bar -> \f:BAR) in case-insensitive mode.
    if (con->IsCaseInsensitive() && !repairName) {
      wstring existingStream;
      wstring requestedStream;
      if (get_file_stream(newFilePath.CorrectCasePath(), nullptr,
                          &existingStream) &&
          get_file_stream(NewFileName, nullptr, &requestedStream)) {
        wstring existingNoType, existingType, reqNoType, reqType;
        if (remove_stream_type(existingStream.c_str(), existingNoType,
                               existingType) &&
            remove_stream_type(requestedStream.c_str(), reqNoType, reqType) &&
            _wcsicmp(existingNoType.c_str(), reqNoType.c_str()) == 0 &&
            wcscmp(existingNoType.c_str(), reqNoType.c_str()) != 0) {
          needRepair = true;
        }
      }
    }

    // Rebind m_id_table so this handle and future opens of the renamed stream
    // continue sharing the same CryptOpenFile mutex.
    con->m_openfiles.RebindFileId(handle, ctx->OpenFileLock);
  }

  if (!ctx->IsDirectory && !repairName) {
    con->m_openfiles.Rename(FileName, NewFileName, handle);
  }

  const wstring newCorrect = newFilePath.CorrectCasePath();
  UpdatePlainPath(ctx, newCorrect);
  if (outNewCorrectPath != nullptr) {
    *outNewCorrectPath = newCorrect;
  }
  return STATUS_SUCCESS;
}

NTSTATUS WinFspRename(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                      PWSTR FileName, PWSTR NewFileName,
                      BOOLEAN ReplaceIfExists) {
  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    if (con->m_read_only) {
      return STATUS_MEDIA_WRITE_PROTECTED;
    }
    if (IsRootStreamPath(FileName) || IsRootStreamPath(NewFileName)) {
      return STATUS_OBJECT_NAME_INVALID;
    }
    if (IsProtectedForwardConfigPath(con, FileName)) {
      return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    if (IsProtectedForwardConfigPath(con, NewFileName)) {
      return STATUS_ACCESS_DENIED;
    }
    // WinFsp only supplies AccessToken on Rename when the target exists; if no
    // token is present the handle was already checked at Open/Create time.
    if (DenyOtherSession(con, false)) {
      return STATUS_ACCESS_DENIED;
    }

    auto *ctx = static_cast<CryptFileContext *>(FileContext0);
    const wstring cleanOldFileName = StripDefaultDataStream(FileName);
    const wstring cleanNewFileName = StripDefaultDataStream(NewFileName);
    wstring newCorrectPath;
    NTSTATUS status = STATUS_SUCCESS;
    {
      ScopedSrwExclusive hlock(&ctx->HandleLock);
      if (ctx->Handle == INVALID_HANDLE_VALUE) {
        return STATUS_INVALID_HANDLE;
      }

      unordered_map<wstring, wstring> rename_streams_map;
      if (!con->GetConfig()->m_PlaintextNames && con->GetConfig()->DirIV() &&
          !ctx->IsNamedStream) {
        wstring fromDir, toDir;
        get_file_directory(cleanOldFileName.c_str(), fromDir);
        get_file_directory(cleanNewFileName.c_str(), toDir);
        if (compare_names(con, fromDir.c_str(), toDir.c_str()) &&
            !IsNamedStreamPath(FileName)) {
          bool backingSupportsStreams = true;
          DWORD volFlags = 0;
          if (GetVolumeInformationByHandleW(ctx->Handle, nullptr, 0, nullptr,
                                            nullptr, &volFlags, nullptr, 0)) {
            backingSupportsStreams = (volFlags & FILE_NAMED_STREAMS) != 0;
          }
          if (backingSupportsStreams) {
            NTSTATUS enumSt = CryptEnumStreams(
                con, cleanOldFileName.c_str(), nullptr,
                StoreRenameStreamCallback, &rename_streams_map);
            if (!NT_SUCCESS(enumSt) && enumSt != STATUS_END_OF_FILE) {
              DbgPrint(L"WinFspRename: CryptEnumStreams failed for %s "
                       L"(status=0x%08x)\n",
                       FileName, enumSt);
              return enumSt;
            }
          }
        }
      }

      bool hasNamedStreamsToMigrate = false;
      for (const auto &it : rename_streams_map) {
        if (!it.second.empty() && wcscmp(it.second.c_str(), L":") != 0 &&
            _wcsicmp(it.second.c_str(), L"::$DATA") != 0) {
          hasNamedStreamsToMigrate = true;
          break;
        }
      }

      FILE_BASIC_INFO savedBasic = {};
      bool haveSavedTimes = false;
      bool renamedAnyStream = false;

      struct MigratedStreamRecord {
        wstring newStreamTarget;
        wstring oldStreamTarget;
      };
      vector<MigratedStreamRecord> migratedStreams;
      wstring oldBaseEncForStreams;

      auto revertMigratedStreams = [&]() {
        for (auto rit = migratedStreams.rbegin();
             rit != migratedStreams.rend(); ++rit) {
          wstring curStreamPath = oldBaseEncForStreams + rit->newStreamTarget;
          BackingHandleGuard hRevGuard(CreateFileW(
              curStreamPath.c_str(), DELETE | FILE_READ_ATTRIBUTES,
              FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
              OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
          if (hRevGuard.Handle == INVALID_HANDLE_VALUE &&
              GetLastError() == ERROR_ACCESS_DENIED) {
            hRevGuard.Handle = CreateFileW(
                curStreamPath.c_str(), DELETE,
                FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
          }
          if (hRevGuard.Handle != INVALID_HANDLE_VALUE) {
            shared_ptr<CryptOpenFile> lock =
                con->m_openfiles.GetOpenFile(hRevGuard.Handle, nullptr);
            if (RenameHandleByInfo(hRevGuard.Handle, rit->oldStreamTarget,
                                   TRUE)) {
              if (lock) {
                con->m_openfiles.RebindFileId(hRevGuard.Handle, lock);
              }
            } else {
              DbgPrint(L"WinFspRename: failed to revert ADS %s (err=%u)\n",
                       rit->oldStreamTarget.c_str(), GetLastError());
            }
          } else {
            DbgPrint(L"WinFspRename: failed to open ADS %s for revert "
                     L"(err=%u)\n",
                     rit->newStreamTarget.c_str(), GetLastError());
          }
        }
      };

      auto restoreTimestampsIfNeeded = [&]() {
        if (renamedAnyStream && haveSavedTimes) {
          FILE_BASIC_INFO restoreTimes = {};
          restoreTimes.CreationTime = savedBasic.CreationTime;
          restoreTimes.LastAccessTime = savedBasic.LastAccessTime;
          restoreTimes.LastWriteTime = savedBasic.LastWriteTime;
          restoreTimes.ChangeTime.QuadPart = 0;
          restoreTimes.FileAttributes = 0;
          SetFileInformationByHandle(ctx->Handle, FileBasicInfo, &restoreTimes,
                                     sizeof(restoreTimes));
        }
      };

      // Re-encrypt cross-directory ADS in place on the source object BEFORE
      // the irreversible main RenameHandleByInfo so any stream failure or
      // ReplaceIfExists target never leaves WinFsp's FileNode out of sync with
      // the backing filesystem.
      if (hasNamedStreamsToMigrate) {
        FileNameEnc oldNameWithoutStream(con, cleanOldFileName.c_str());
        const WCHAR *oldEncPtr =
            static_cast<const WCHAR *>(oldNameWithoutStream);
        if (!oldEncPtr) {
          DWORD err = GetLastError();
          return CryptWinFspToNtStatus(err ? err : ERROR_PATH_NOT_FOUND);
        }
        oldBaseEncForStreams = StripDefaultDataStream(oldEncPtr);

        FileNameEnc newNameWithoutStream(con, cleanNewFileName.c_str());
        const WCHAR *newEncPtr =
            static_cast<const WCHAR *>(newNameWithoutStream);
        if (!newEncPtr) {
          DWORD err = GetLastError();
          return CryptWinFspToNtStatus(err ? err : ERROR_PATH_NOT_FOUND);
        }
        const wstring newBaseEncCheck = StripDefaultDataStream(newEncPtr);
        if (!ReplaceIfExists &&
            GetFileAttributesW(newBaseEncCheck.c_str()) !=
                INVALID_FILE_ATTRIBUTES) {
          return STATUS_OBJECT_NAME_COLLISION;
        }

        // Save timestamps before renaming streams so cross-dir ADS
        // re-encryption does not clobber LastWriteTime on the moved object.
        haveSavedTimes =
            GetFileInformationByHandleEx(ctx->Handle, FileBasicInfo,
                                         &savedBasic,
                                         sizeof(savedBasic)) != FALSE;

        DWORD streamMigrationErr = ERROR_SUCCESS;
        try {
          migratedStreams.reserve(rename_streams_map.size());

          for (const auto &it : rename_streams_map) {
            if (it.second.empty() || wcscmp(it.second.c_str(), L":") == 0 ||
                _wcsicmp(it.second.c_str(), L"::$DATA") == 0) {
              continue;
            }

            wstring oldEncWithOldStream = oldBaseEncForStreams + it.first;
            wstring newNameWithStream = cleanNewFileName + it.second;
            FileNameEnc newEncWithNewStream(con, newNameWithStream.c_str());
            const WCHAR *dstEnc =
                static_cast<const WCHAR *>(newEncWithNewStream);
            if (!dstEnc) {
              DWORD err = GetLastError();
              streamMigrationErr = err ? err : ERROR_PATH_NOT_FOUND;
              break;
            }

            wstring oldStreamTarget;
            wstring newStreamTarget;
            if (!ExtractStreamRenameTarget(oldEncWithOldStream.c_str(),
                                           oldStreamTarget) ||
                !ExtractStreamRenameTarget(dstEnc, newStreamTarget)) {
              streamMigrationErr = ERROR_INVALID_NAME;
              break;
            }

            // Forward-mode stream data is encrypted with its own random
            // 16-byte file ID header (independent of dir_iv), so an O(1)
            // in-place NTFS stream rename on the source object re-encrypts
            // the stream name even on READONLY items and preserves open ADS
            // handles. Request FILE_READ_ATTRIBUTES so SMB2 QueryFileIdKey
            // succeeds on the stream handle.
            {
              BackingHandleGuard hStreamGuard(CreateFileW(
                  oldEncWithOldStream.c_str(), DELETE | FILE_READ_ATTRIBUTES,
                  FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                  nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
              if (hStreamGuard.Handle == INVALID_HANDLE_VALUE &&
                  GetLastError() == ERROR_ACCESS_DENIED) {
                hStreamGuard.Handle = CreateFileW(
                    oldEncWithOldStream.c_str(), DELETE,
                    FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
                    nullptr);
              }
              if (hStreamGuard.Handle != INVALID_HANDLE_VALUE) {
                shared_ptr<CryptOpenFile> existingStreamLock =
                    con->m_openfiles.GetOpenFile(hStreamGuard.Handle, nullptr);
                if (RenameHandleByInfo(hStreamGuard.Handle, newStreamTarget,
                                       TRUE)) {
                  if (existingStreamLock) {
                    con->m_openfiles.RebindFileId(hStreamGuard.Handle,
                                                  existingStreamLock);
                  }
                  migratedStreams.push_back(
                      {newStreamTarget, oldStreamTarget});
                  renamedAnyStream = true;
                  continue;
                }
              }
            }

            // Fallback to copy+delete on the source object if in-place stream
            // rename failed.
            wstring oldNameWithStream = cleanOldFileName + it.second;
            wstring srcEncWithNewStream =
                oldBaseEncForStreams + newStreamTarget;
            BackingHandleGuard hSrcGuard(CreateFileW(
                oldEncWithOldStream.c_str(), GENERIC_READ,
                FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
            if (hSrcGuard.Handle == INVALID_HANDLE_VALUE) {
              DWORD err = GetLastError();
              DbgPrint(L"WinFspRename: failed to migrate ADS %s (err=%u)\n",
                       it.second.c_str(), err);
              streamMigrationErr = err ? err : ERROR_IO_DEVICE;
              break;
            }

            struct OpenFileCloseGuard {
              CryptContext *Con = nullptr;
              LPCWSTR Path = nullptr;
              HANDLE Handle = INVALID_HANDLE_VALUE;
              ~OpenFileCloseGuard() noexcept {
                if (Con && Path && Handle != INVALID_HANDLE_VALUE) {
                  try {
                    Con->m_openfiles.CloseFile(Path, Handle);
                  } catch (...) {
                  }
                }
              }
            };
            struct DstStreamCleanupGuard {
              LPCWSTR Path = nullptr;
              bool Active = false;
              ~DstStreamCleanupGuard() noexcept {
                if (Active && Path) {
                  DeleteFileW(Path);
                }
              }
            };

            DstStreamCleanupGuard dstCleanup;
            dstCleanup.Path = srcEncWithNewStream.c_str();
            bool copyOk = false;
            DWORD copyErr = ERROR_SUCCESS;
            {
              con->m_openfiles.OpenFile(oldNameWithStream.c_str(),
                                        hSrcGuard.Handle);
              OpenFileCloseGuard srcOpenGuard{con, oldNameWithStream.c_str(),
                                              hSrcGuard.Handle};

              BackingHandleGuard hDstGuard(CreateFileW(
                  srcEncWithNewStream.c_str(), GENERIC_READ | GENERIC_WRITE,
                  FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE,
                  nullptr, CREATE_NEW, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
              if (hDstGuard.Handle != INVALID_HANDLE_VALUE) {
                dstCleanup.Active = true;
                con->m_openfiles.OpenFile(newNameWithStream.c_str(),
                                          hDstGuard.Handle);
                OpenFileCloseGuard dstOpenGuard{con, newNameWithStream.c_str(),
                                                hDstGuard.Handle};
                unique_ptr<CryptFile> src(CryptFile::NewInstance(con));
                unique_ptr<CryptFile> dst(CryptFile::NewInstance(con));
                if (src && dst &&
                    src->Associate(con, hSrcGuard.Handle,
                                   oldNameWithStream.c_str(), false) &&
                    dst->Associate(con, hDstGuard.Handle,
                                   newNameWithStream.c_str(), true)) {
                  constexpr DWORD kBufSize = 64 * 1024;
                  unique_ptr<BYTE[]> buf(new (nothrow) BYTE[kBufSize]);
                  if (buf) {
                    copyOk = true;
                    LONGLONG offset = 0;
                    DWORD nRead = 0;
                    while (true) {
                      if (!src->Read(buf.get(), kBufSize, &nRead, offset)) {
                        copyErr = GetLastError();
                        copyOk = false;
                        break;
                      }
                      if (nRead == 0) {
                        break;
                      }
                      DWORD nWritten = 0;
                      if (!dst->Write(buf.get(), nRead, &nWritten, offset,
                                      FALSE, FALSE) ||
                          nWritten != nRead) {
                        copyErr = GetLastError();
                        copyOk = false;
                        break;
                      }
                      offset += nRead;
                    }
                  } else {
                    copyErr = ERROR_NOT_ENOUGH_MEMORY;
                  }
                } else {
                  copyErr = GetLastError();
                }
              } else {
                copyErr = GetLastError();
              }
            }

            if (copyOk) {
              // Record in migratedStreams before dismissing dstCleanup or
              // deleting the old stream so bad_alloc cleanly reverts the copy.
              migratedStreams.push_back({newStreamTarget, oldStreamTarget});
              dstCleanup.Active = false;
              if (!DeleteFileW(oldEncWithOldStream.c_str())) {
                DbgPrint(L"WinFspRename: failed to delete old ADS %s "
                         L"(err=%u)\n",
                         it.second.c_str(), GetLastError());
              }
              renamedAnyStream = true;
            } else {
              streamMigrationErr = copyErr ? copyErr : ERROR_IO_DEVICE;
              break;
            }
          }
        } catch (const std::bad_alloc &) {
          streamMigrationErr = ERROR_NOT_ENOUGH_MEMORY;
        } catch (...) {
          streamMigrationErr = ERROR_IO_DEVICE;
        }

        if (streamMigrationErr != ERROR_SUCCESS) {
          revertMigratedStreams();
          restoreTimestampsIfNeeded();
          return CryptWinFspToNtStatus(streamMigrationErr);
        }
      }

      bool needRepair = false;
      wstring oldEncCaptured;
      status = WinFspRenameInternal(con, ctx, ctx->Handle, FileName,
                                    NewFileName, ReplaceIfExists, needRepair,
                                    false, &oldEncCaptured, &newCorrectPath);

      if (!NT_SUCCESS(status)) {
        if (!migratedStreams.empty()) {
          revertMigratedStreams();
        }
        restoreTimestampsIfNeeded();
        return status;
      }

      if (con->IsCaseInsensitive() && needRepair) {
        NTSTATUS repairSt = WinFspRenameInternal(
            con, ctx, ctx->Handle, NewFileName, NewFileName, TRUE, needRepair,
            true, nullptr, &newCorrectPath);
        if (!NT_SUCCESS(repairSt)) {
          // The main rename already succeeded on disk; log the failed case
          // repair rather than returning an error that would diverge WinFsp's
          // FileNode name from disk.
          DbgPrint(L"WinFspRename: case-repair rename failed for %s "
                   L"(status=0x%08x)\n",
                   NewFileName, repairSt);
        }
      }

      restoreTimestampsIfNeeded();
      SetLastError(0);

      if (ctx->IsDirectory && con->GetConfig()->DirIV() &&
          !oldEncCaptured.empty()) {
        con->m_dir_iv_cache.remove_tree(oldEncCaptured.c_str());
      }
    }

    if (status == STATUS_SUCCESS && !newCorrectPath.empty()) {
      UpdateSiblingPathsOnRename(con, FileName, newCorrectPath,
                                 ctx->IsDirectory);
    }

    return status;
  });
}

NTSTATUS WinFspGetSecurity(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                           PSECURITY_DESCRIPTOR SecurityDescriptor,
                           SIZE_T *PSecurityDescriptorSize) {
  UNREFERENCED_PARAMETER(FileSystem);

  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    auto *ctx = static_cast<CryptFileContext *>(FileContext0);

    ScopedSrwShared hlock(&ctx->HandleLock);
    if (ctx->Handle == INVALID_HANDLE_VALUE) {
      return STATUS_INVALID_HANDLE;
    }

    SECURITY_INFORMATION secInfo = QuerySecurityMask(ctx->HandleHasSacl);
    DWORD bufLen =
        SecurityDescriptor ? static_cast<DWORD>(*PSecurityDescriptorSize) : 0;
    DWORD needed = 0;
    if (!GetKernelObjectSecurity(ctx->Handle, secInfo, SecurityDescriptor,
                                 bufLen, &needed)) {
      DWORD err = GetLastError();
      if (err == ERROR_ACCESS_DENIED && (secInfo & SACL_SECURITY_INFORMATION)) {
        secInfo &= ~SACL_SECURITY_INFORMATION;
        needed = 0;
        if (GetKernelObjectSecurity(ctx->Handle, secInfo, SecurityDescriptor,
                                    bufLen, &needed)) {
          *PSecurityDescriptorSize = needed;
          return STATUS_SUCCESS;
        }
        err = GetLastError();
      }
      *PSecurityDescriptorSize = needed;
      return (err == ERROR_INSUFFICIENT_BUFFER) ? STATUS_BUFFER_OVERFLOW
                                                : CryptWinFspToNtStatus(err);
    }

    *PSecurityDescriptorSize = needed;
    return STATUS_SUCCESS;
  });
}

NTSTATUS WinFspSetSecurity(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                           SECURITY_INFORMATION SecurityInformation,
                           PSECURITY_DESCRIPTOR ModificationDescriptor) {
  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    if (con->m_read_only) {
      return STATUS_MEDIA_WRITE_PROTECTED;
    }

    auto *ctx = static_cast<CryptFileContext *>(FileContext0);
    ScopedSrwShared hlock(&ctx->HandleLock);
    if (ctx->Handle == INVALID_HANDLE_VALUE) {
      return STATUS_INVALID_HANDLE;
    }

    if (!SetKernelObjectSecurity(ctx->Handle, SecurityInformation,
                                 ModificationDescriptor)) {
      return CryptWinFspToNtStatus(GetLastError());
    }

    return STATUS_SUCCESS;
  });
}

struct DirFillState {
  PVOID *DirBuffer;
  NTSTATUS Result;
};

int WINAPI WinFspFillDirCallback(PWIN32_FIND_DATAW fdata,
                                 PWIN32_FIND_DATAW fdata_orig, void *cb_ctx,
                                 void *unused_ctx) {
  UNREFERENCED_PARAMETER(fdata_orig);
  UNREFERENCED_PARAMETER(unused_ctx);

  auto *state = static_cast<DirFillState *>(cb_ctx);
  if (!NT_SUCCESS(state->Result)) {
    return 1;
  }

  union {
    UINT8 B[FIELD_OFFSET(FSP_FSCTL_DIR_INFO, FileNameBuf) +
            MAX_PATH * sizeof(WCHAR)];
    FSP_FSCTL_DIR_INFO D;
  } buf;
  FSP_FSCTL_DIR_INFO *dirInfo = &buf.D;
  memset(dirInfo, 0, FIELD_OFFSET(FSP_FSCTL_DIR_INFO, FileNameBuf));

  const size_t nameLen = wcslen(fdata->cFileName);
  if (nameLen >= MAX_PATH) {
    return 0;
  }

  dirInfo->Size = static_cast<UINT16>(
      FIELD_OFFSET(FSP_FSCTL_DIR_INFO, FileNameBuf) + nameLen * sizeof(WCHAR));
  dirInfo->FileInfo.FileAttributes = fdata->dwFileAttributes;
  dirInfo->FileInfo.ReparseTag = 0;
  if (fdata->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
    dirInfo->FileInfo.FileSize = 0;
    dirInfo->FileInfo.AllocationSize = 0;
  } else {
    dirInfo->FileInfo.FileSize =
        (static_cast<UINT64>(fdata->nFileSizeHigh) << 32) |
        static_cast<UINT64>(fdata->nFileSizeLow);
    dirInfo->FileInfo.AllocationSize =
        ((dirInfo->FileInfo.FileSize + kCryptAllocationUnit - 1) /
         kCryptAllocationUnit) *
        kCryptAllocationUnit;
  }
  dirInfo->FileInfo.CreationTime =
      (static_cast<UINT64>(fdata->ftCreationTime.dwHighDateTime) << 32) |
      fdata->ftCreationTime.dwLowDateTime;
  dirInfo->FileInfo.LastAccessTime =
      (static_cast<UINT64>(fdata->ftLastAccessTime.dwHighDateTime) << 32) |
      fdata->ftLastAccessTime.dwLowDateTime;
  dirInfo->FileInfo.LastWriteTime =
      (static_cast<UINT64>(fdata->ftLastWriteTime.dwHighDateTime) << 32) |
      fdata->ftLastWriteTime.dwLowDateTime;
  dirInfo->FileInfo.ChangeTime = dirInfo->FileInfo.LastWriteTime;
  dirInfo->FileInfo.IndexNumber = 0;
  dirInfo->FileInfo.HardLinks = 0;
  memcpy(dirInfo->FileNameBuf, fdata->cFileName, nameLen * sizeof(WCHAR));

  if (!FspFileSystemFillDirectoryBuffer(state->DirBuffer, dirInfo,
                                        &state->Result)) {
    return 1;
  }
  return 0;
}

NTSTATUS WinFspReadDirectory(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                             PWSTR Pattern, PWSTR Marker, PVOID Buffer,
                             ULONG BufferLength, PULONG PBytesTransferred) {
  UNREFERENCED_PARAMETER(Pattern);
  *PBytesTransferred = 0;

  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    auto *ctx = static_cast<CryptFileContext *>(FileContext0);
    if (!ctx->IsDirectory) {
      return STATUS_NOT_A_DIRECTORY;
    }

    NTSTATUS dirBufResult = STATUS_SUCCESS;
    if (FspFileSystemAcquireDirectoryBuffer(&ctx->DirBuffer, Marker == nullptr,
                                            &dirBufResult)) {
      struct DirBufferReleaseGuard {
        PVOID *Buf;
        ~DirBufferReleaseGuard() { FspFileSystemReleaseDirectoryBuffer(Buf); }
      } dirBufGuard{&ctx->DirBuffer};

      wstring plainPath = CopyPlainPath(ctx);
      FileNameEnc filePath(con, plainPath.c_str());
      const WCHAR *encPath = static_cast<const WCHAR *>(filePath);
      if (!encPath) {
        DWORD err = GetLastError();
        dirBufResult = CryptWinFspToNtStatus(err ? err : ERROR_PATH_NOT_FOUND);
      } else {
        DirFillState state = {&ctx->DirBuffer, STATUS_SUCCESS};
        DWORD findErr = find_files(con, filePath.CorrectCasePath(), encPath,
                                   WinFspFillDirCallback, &state, nullptr);
        if (findErr != 0) {
          if (!NT_SUCCESS(state.Result)) {
            dirBufResult = state.Result;
          } else {
            dirBufResult = CryptWinFspToNtStatus(findErr);
          }
        } else if (!NT_SUCCESS(state.Result)) {
          dirBufResult = state.Result;
        }
      }
    }

    if (!NT_SUCCESS(dirBufResult)) {
      return dirBufResult;
    }

    FspFileSystemReadDirectoryBuffer(&ctx->DirBuffer, Marker, Buffer,
                                     BufferLength, PBytesTransferred);
    return STATUS_SUCCESS;
  });
}

NTSTATUS WinFspGetStreamInfo(FSP_FILE_SYSTEM *FileSystem, PVOID FileContext0,
                             PVOID Buffer, ULONG Length,
                             PULONG PBytesTransferred) {
  *PBytesTransferred = 0;

  return RunWinFspStatusCallback([&]() -> NTSTATUS {
    CryptContext *con = GetCryptContext(FileSystem);
    auto *ctx = static_cast<CryptFileContext *>(FileContext0);

    wstring plainPath = CopyPlainPath(ctx);
    wstring basePath;
    if (ctx->IsNamedStream &&
        get_file_stream(plainPath.c_str(), &basePath, nullptr) &&
        !basePath.empty()) {
      plainPath = basePath;
    }

    // The vault root directory on the host may carry unencrypted cloud-sync ADS
    // (e.g. Dropbox/OneDrive); report no named streams for "\".
    if (plainPath == L"\\") {
      FspFileSystemAddStreamInfo(nullptr, Buffer, Length, PBytesTransferred);
      return STATUS_SUCCESS;
    }

    bool bufferFull = false;
    CryptStreamSink sink = [&](const WIN32_FIND_STREAM_DATA &data) -> bool {
      // WinFsp expects stream names without the leading ':' and without
      // trailing ":$DATA" (so "::$DATA" becomes "" and ":foo:$DATA" becomes
      // "foo").
      LPCWSTR rawName = data.cStreamName;
      if (rawName[0] == L':') {
        rawName++;
      }
      wstring streamName(rawName);
      const wstring dataSuffix = L":$DATA";
      if (streamName.size() >= dataSuffix.size() &&
          _wcsicmp(streamName.c_str() + streamName.size() - dataSuffix.size(),
                   dataSuffix.c_str()) == 0) {
        streamName.erase(streamName.size() - dataSuffix.size());
      }

      union {
        UINT8 B[FIELD_OFFSET(FSP_FSCTL_STREAM_INFO, StreamNameBuf) +
                MAX_PATH * sizeof(WCHAR)];
        FSP_FSCTL_STREAM_INFO S;
      } buf;
      FSP_FSCTL_STREAM_INFO *si = &buf.S;
      memset(si, 0, FIELD_OFFSET(FSP_FSCTL_STREAM_INFO, StreamNameBuf));

      const size_t nameLen = streamName.size();
      if (nameLen >= MAX_PATH) {
        return true;
      }
      si->Size = static_cast<UINT16>(
          FIELD_OFFSET(FSP_FSCTL_STREAM_INFO, StreamNameBuf) +
          nameLen * sizeof(WCHAR));
      si->StreamSize = static_cast<UINT64>(data.StreamSize.QuadPart);
      si->StreamAllocationSize =
          ((si->StreamSize + kCryptAllocationUnit - 1) / kCryptAllocationUnit) *
          kCryptAllocationUnit;
      memcpy(si->StreamNameBuf, streamName.c_str(), nameLen * sizeof(WCHAR));

      if (!FspFileSystemAddStreamInfo(si, Buffer, Length, PBytesTransferred)) {
        bufferFull = true;
        return false;
      }
      return true;
    };

    NTSTATUS status =
        CryptEnumStreams(con, plainPath.c_str(), &sink, nullptr, nullptr);
    if (bufferFull) {
      // WinFsp expects STATUS_SUCCESS without EOF marker when buffer fills up.
      return STATUS_SUCCESS;
    }
    if (status == STATUS_SUCCESS || status == STATUS_END_OF_FILE) {
      FspFileSystemAddStreamInfo(nullptr, Buffer, Length, PBytesTransferred);
      return STATUS_SUCCESS;
    }
    return status;
  });
}

}  // namespace

NTSTATUS CryptWinFspToNtStatus(DWORD dwError) {
  switch (dwError) {
    case ERROR_SUCCESS:
      return STATUS_UNSUCCESSFUL;
    case ERROR_INVALID_DATA:
      return STATUS_DATA_ERROR;
    case ERROR_DATA_CHECKSUM_ERROR:
      return STATUS_CRC_ERROR;
    case ERROR_FILE_EXISTS:
    case ERROR_ALREADY_EXISTS:
      return STATUS_OBJECT_NAME_COLLISION;
    default:
      return FspNtStatusFromWin32(dwError);
  }
}

bool CryptWinFspHasPendingVolumeLabelChange(CryptContext *con) {
  if (!con) {
    return false;
  }
  lock_guard<mutex> lock(g_VolumeLabelMutex);
  auto it = g_VolumeLabelDirty.find(con);
  return it != g_VolumeLabelDirty.end() && it->second;
}

bool CryptWinFspPersistVolumeLabelIfChanged(CryptContext *con, bool &writeOk) {
  writeOk = true;
  if (!con) {
    return false;
  }
  lock_guard<mutex> lock(g_VolumeLabelMutex);
  auto it = g_VolumeLabelDirty.find(con);
  if (it == g_VolumeLabelDirty.end() || !it->second) {
    return false;
  }
  writeOk = con->GetConfig()->write_updated_config_file(nullptr, nullptr, 0);
  if (writeOk) {
    it->second = false;
  }
  return true;
}

void CryptWinFspCleanupVolumeState(CryptContext *con) {
  if (!con) {
    return;
  }
  RunWinFspVoidCallback([&]() {
    {
      lock_guard<mutex> lock(g_VolumeLabelMutex);
      g_VolumeLabelDirty.erase(con);
    }
    unordered_set<CryptFileContext *> remaining;
    {
      lock_guard<mutex> lock(g_OpenContextsMutex);
      auto it = g_OpenContexts.find(con);
      if (it != g_OpenContexts.end()) {
        remaining.swap(it->second);
        g_OpenContexts.erase(it);
      }
    }
    // On forced unmount while handles remain open, WinFsp stops the dispatcher
    // without invoking WinFspClose; release remaining contexts and handles now.
    for (CryptFileContext *ctx : remaining) {
      try {
        ScopedSrwExclusive hlock(&ctx->HandleLock);
        CloseBackingHandleLocked(con, ctx);
      } catch (...) {
        if (ctx->Handle != INVALID_HANDLE_VALUE) {
          HANDLE h = ctx->Handle;
          ctx->Handle = INVALID_HANDLE_VALUE;
          ctx->OpenFileLock.reset();
          CloseHandle(h);
        }
      }
      FspFileSystemDeleteDirectoryBuffer(&ctx->DirBuffer);
      delete ctx;
    }
  });
}

std::vector<CryptWinFspOpenHandleSnapshot>
CryptWinFspGetOpenHandles(CryptContext *con) {
  std::vector<CryptWinFspOpenHandleSnapshot> result;
  if (!con) {
    return result;
  }
  lock_guard<mutex> lock(g_OpenContextsMutex);
  auto it = g_OpenContexts.find(con);
  if (it == g_OpenContexts.end()) {
    return result;
  }
  result.reserve(it->second.size());
  for (CryptFileContext *ctx : it->second) {
    if (!ctx->HasBackingHandle.load(std::memory_order_acquire)) {
      continue;
    }
    CryptWinFspOpenHandleSnapshot snap;
    snap.PlainPath = CopyPlainPath(ctx);
    snap.CreatorPid = ctx->CreatorPid;
    snap.OpenedTime100ns = ctx->OpenedTime100ns;
    snap.IsDirectory = ctx->IsDirectory;
    result.push_back(std::move(snap));
  }
  return result;
}

FSP_FILE_SYSTEM_INTERFACE g_CryptWinFspInterface = {
    WinFspGetVolumeInfo,    // GetVolumeInfo
    WinFspSetVolumeLabel,   // SetVolumeLabel
    WinFspGetSecurityByName,// GetSecurityByName
    WinFspCreate,           // Create
    WinFspOpen,             // Open
    WinFspOverwrite,        // Overwrite
    WinFspCleanup,          // Cleanup
    WinFspClose,            // Close
    WinFspRead,             // Read
    WinFspWrite,            // Write
    WinFspFlush,            // Flush
    WinFspGetFileInfo,      // GetFileInfo
    WinFspSetBasicInfo,     // SetBasicInfo
    WinFspSetFileSize,      // SetFileSize
    WinFspCanDelete,        // CanDelete
    WinFspRename,           // Rename
    WinFspGetSecurity,      // GetSecurity
    WinFspSetSecurity,      // SetSecurity
    WinFspReadDirectory,    // ReadDirectory
    nullptr,                // ResolveReparsePoints
    nullptr,                // GetReparsePoint
    nullptr,                // SetReparsePoint
    nullptr,                // DeleteReparsePoint
    WinFspGetStreamInfo,    // GetStreamInfo
    nullptr,                // GetDirInfoByName
    nullptr,                // Control
    nullptr,                // SetDelete
};
