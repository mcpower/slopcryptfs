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

#include <assert.h>

#include "filename/cryptfilename.h"
#include "config/cryptconfig.h"
#include "context/cryptcontext.h"
#include "util/fileutil.h"
#include "file/cryptfile.h"
#include "crypt/cryptdefs.h"
#include "util/util.h"
#include "ui/uiutil.h"
#include "ui/cryptdefaults.h"

#include "file/iobufferpool.h"

#include <vector>
#include <string>
#include <sstream>
#include <mutex>

#include <windows.h>
#include <Shlwapi.h>
#include <winfsp/winfsp.h>
#include "dokan/CryptThreadData.h"
#include "dokan/cryptwinfsp_ops.h"
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <winbase.h>
#include <stdarg.h>

#include <unordered_map>

#include "cryptdokan.h"
#include "cryptdokanpriv.h"
#include "FileNameEnc.h"
#include "MountPointManager.h"

#include "../libcommonutil/commonutil.h"
#include "resource.h"
#include "ui/locutils.h"
#include <atlstr.h>

static DWORD g_SessionId;
static BOOL  g_GotSessionId = FALSE;

static BOOL g_HasSeSecurityPrivilege;

#ifdef _DEBUG
static BOOL g_DebugMode = TRUE;
#else
static BOOL g_DebugMode = FALSE;
#endif
static BOOL g_UseStdErr = FALSE;
static BOOL g_UseLogFile = FALSE;

static FILE* g_DebugLogFile = nullptr;

static std::mutex g_WinFspLoadMutex;
static PVOID g_WinFspModule = nullptr;

static HMODULE EnsureWinFspLoaded()
{
	std::lock_guard<std::mutex> lock(g_WinFspLoadMutex);
	if (g_WinFspModule != nullptr) {
		return static_cast<HMODULE>(g_WinFspModule);
	}
	NTSTATUS st = FspLoad(&g_WinFspModule);
	if (!NT_SUCCESS(st)) {
		g_WinFspModule = nullptr;
		return nullptr;
	}
	return static_cast<HMODULE>(g_WinFspModule);
}

static bool IsAsciiDriveLetter(WCHAR ch)
{
	return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
}

static WCHAR UpperAsciiDriveLetter(WCHAR ch)
{
	return (ch >= L'a' && ch <= L'z') ? static_cast<WCHAR>(ch - L'a' + L'A') : ch;
}

wstring NormalizeWinFspMountPoint(const WCHAR *mountpoint)
{
	wstring mp(mountpoint ? mountpoint : L"");
	if (mp.size() == 1 && IsAsciiDriveLetter(mp[0])) {
		mp[0] = UpperAsciiDriveLetter(mp[0]);
		mp.push_back(L':');
		return mp;
	}
	while (mp.size() > 2 && mp.back() == L'\\') {
		mp.pop_back();
	}
	if (mp.size() == 2 && IsAsciiDriveLetter(mp[0]) && mp[1] == L':') {
		mp[0] = UpperAsciiDriveLetter(mp[0]);
	}
	return mp;
}

static bool CheckParentDirOnNtfs(const wstring &normMountPoint, bool &parentExists)
{
	parentExists = false;
	size_t lastSlash = normMountPoint.find_last_of(L'\\');
	if (lastSlash == wstring::npos || lastSlash < 2) {
		return false;
	}
	wstring parent = normMountPoint.substr(0, lastSlash);
	if (parent.size() == 2 && IsAsciiDriveLetter(parent[0]) && parent[1] == L':') {
		parent.push_back(L'\\');
	}
	DWORD parentAttrs = GetFileAttributesW(parent.c_str());
	if (parentAttrs == INVALID_FILE_ATTRIBUTES ||
	    (parentAttrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
		return false;
	}
	parentExists = true;
	WCHAR volPath[MAX_PATH] = {};
	if (!GetVolumePathNameW(parent.c_str(), volPath,
	                        static_cast<DWORD>(std::size(volPath)))) {
		return false;
	}
	WCHAR fsName[64] = {};
	if (!GetVolumeInformationW(volPath, nullptr, 0, nullptr, nullptr, nullptr,
	                           fsName, static_cast<DWORD>(std::size(fsName)))) {
		return false;
	}
	return _wcsicmp(fsName, L"NTFS") == 0;
}

static bool IsSuitableWinFspMountDir(const wstring &normMountPoint,
                                     bool &existedBeforeMount,
                                     wstring &errMes)
{
	existedBeforeMount = false;
	DWORD attrs = GetFileAttributesW(normMountPoint.c_str());
	if (attrs == INVALID_FILE_ATTRIBUTES) {
		DWORD err = GetLastError();
		if (err == ERROR_FILE_NOT_FOUND) {
			bool parentExists = false;
			if (CheckParentDirOnNtfs(normMountPoint, parentExists)) {
				// Accept a non-existent mount path whose NTFS parent exists
				// (e.g. after a previous crash removed a WinFsp junction).
				return true;
			}
			errMes = LocUtils::GetStringFromResources(
				parentExists ? IDS_MPOINT_DIR_EMPTY_NTFS : IDS_MPOINT_DIR_NOT_EXIST);
			return false;
		}
		errMes = LocUtils::GetStringFromResources(IDS_MPOINT_DIR_NOT_EXIST);
		return false;
	}
	existedBeforeMount = true;
	if (!is_suitable_mountpoint(normMountPoint.c_str())) {
		errMes = LocUtils::GetStringFromResources(IDS_MPOINT_DIR_EMPTY_NTFS);
		return false;
	}
	return true;
}

static bool CaptureMountDirDaclSd(const wstring &dirPath, vector<BYTE> &outSd)
{
	outSd.clear();
	DWORD needed = 0;
	if (!GetFileSecurityW(dirPath.c_str(), DACL_SECURITY_INFORMATION, nullptr, 0, &needed)) {
		if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed == 0) {
			return false;
		}
	}
	if (needed == 0) {
		return false;
	}
	vector<BYTE> buf(needed);
	DWORD actual = 0;
	if (!GetFileSecurityW(dirPath.c_str(), DACL_SECURITY_INFORMATION,
	                      buf.data(), needed, &actual) ||
	    !IsValidSecurityDescriptor(buf.data())) {
		return false;
	}
	// Only preserve the DACL explicitly if inheritance is protected or the
	// directory carries an explicit (non-inherited) / NULL / empty DACL;
	// otherwise let CreateDirectoryW(..., nullptr) inherit cleanly from the
	// parent without duplicating inherited ACEs as explicit entries.
	SECURITY_DESCRIPTOR_CONTROL control = 0;
	DWORD revision = 0;
	BOOL daclPresent = FALSE;
	PACL pDacl = nullptr;
	BOOL daclDefaulted = FALSE;
	if (!GetSecurityDescriptorControl(buf.data(), &control, &revision) ||
	    !GetSecurityDescriptorDacl(buf.data(), &daclPresent, &pDacl, &daclDefaulted)) {
		return false;
	}
	bool hasCustomDacl = (control & SE_DACL_PROTECTED) != 0;
	if (!hasCustomDacl && daclPresent) {
		if (pDacl == nullptr || pDacl->AceCount == 0) {
			hasCustomDacl = true;
		} else {
			for (DWORD i = 0; i < pDacl->AceCount; ++i) {
				PACE_HEADER ace = nullptr;
				if (GetAce(pDacl, i, reinterpret_cast<LPVOID *>(&ace)) &&
				    ace != nullptr && (ace->AceFlags & INHERITED_ACE) == 0) {
					hasCustomDacl = true;
					break;
				}
			}
		}
	}
	if (!hasCustomDacl) {
		return false;
	}
	outSd.swap(buf);
	return true;
}

static bool IsValidNormalizedMountPoint(const wstring &mp)
{
	if (mp.empty()) {
		return false;
	}
	if (mp.size() == 2 && IsAsciiDriveLetter(mp[0]) && mp[1] == L':') {
		return true;
	}
	// Reject bare root paths like "\" or "\\".
	bool allSlashes = true;
	for (WCHAR ch : mp) {
		if (ch != L'\\') {
			allSlashes = false;
			break;
		}
	}
	return !allSlashes && mp.size() > 2;
}

static wstring FormatMountFailedMessage(DWORD winErr)
{
	wstring base = LocUtils::GetStringFromResources(IDS_MOUNT_FAILED);
	while (!base.empty() && (base.back() == L'\n' || base.back() == L'\r')) {
		base.pop_back();
	}
	wstring errStr = GetWindowsErrorString(winErr);
	while (!errStr.empty() && (errStr.back() == L'\n' || errStr.back() == L'\r')) {
		errStr.pop_back();
	}
	return base + L" (" + errStr + L")";
}

static bool GetFixedFileVersion(HMODULE hMod, vector<int>& v, wstring& ver)
{
	WCHAR path[MAX_PATH];
	DWORD pathLen = GetModuleFileNameW(hMod, path, MAX_PATH);
	if (pathLen == 0 || pathLen >= MAX_PATH) {
		return false;
	}

	DWORD dummy = 0;
	DWORD infoSize = GetFileVersionInfoSizeW(path, &dummy);
	if (infoSize == 0) {
		return false;
	}

	vector<BYTE> buf(infoSize);
	if (!GetFileVersionInfoW(path, 0, infoSize, buf.data())) {
		return false;
	}

	VS_FIXEDFILEINFO *ffi = nullptr;
	UINT ffiLen = 0;
	if (!VerQueryValueW(buf.data(), L"\\", reinterpret_cast<LPVOID *>(&ffi),
	                    &ffiLen) ||
	    ffi == nullptr || ffiLen < sizeof(VS_FIXEDFILEINFO)) {
		return false;
	}

	int major = HIWORD(ffi->dwFileVersionMS);
	int minor = LOWORD(ffi->dwFileVersionMS);
	int build = HIWORD(ffi->dwFileVersionLS);
	int rev = LOWORD(ffi->dwFileVersionLS);

	v = {major, minor, build, rev};
	ver = to_wstring(major) + L"." + to_wstring(minor) + L"." +
	      to_wstring(build) + L"." + to_wstring(rev);
	return true;
}

int WINAPI
CryptCaseStreamsCallback(PWIN32_FIND_STREAM_DATA pfdata, LPCWSTR encrypted_name,
                         unordered_map<wstring, wstring> *pmap) {
  UNREFERENCED_PARAMETER(encrypted_name);
  wstring stream_without_type;
  wstring type;

  remove_stream_type(pfdata->cStreamName, stream_without_type, type);

  wstring uc_stream;

  touppercase(stream_without_type.c_str(), uc_stream);

  pmap->insert(make_pair(uc_stream, stream_without_type.c_str()));

  return 0;
}

static BOOL AddSeSecurityNamePrivilege() {
  HANDLE token = 0;
  DbgPrint(
      L"## Attempting to add SE_SECURITY_NAME privilege to process token ##\n");
  DWORD err;
  LUID luid;
  if (!LookupPrivilegeValue(0, SE_SECURITY_NAME, &luid)) {
    err = GetLastError();
    if (err != ERROR_SUCCESS) {
      DbgPrint(L"  failed: Unable to lookup privilege value. error = %u\n",
               err);
      return FALSE;
    }
  }

  LUID_AND_ATTRIBUTES attr;
  attr.Attributes = SE_PRIVILEGE_ENABLED;
  attr.Luid = luid;

  TOKEN_PRIVILEGES priv;
  priv.PrivilegeCount = 1;
  priv.Privileges[0] = attr;

  if (!OpenProcessToken(GetCurrentProcess(),
                        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
    err = GetLastError();
    if (err != ERROR_SUCCESS) {
      DbgPrint(L"  failed: Unable obtain process token. error = %u\n", err);
      return FALSE;
    }
  }

  TOKEN_PRIVILEGES oldPriv;
  DWORD retSize;
  AdjustTokenPrivileges(token, FALSE, &priv, sizeof(TOKEN_PRIVILEGES), &oldPriv,
                        &retSize);
  err = GetLastError();
  if (err != ERROR_SUCCESS) {
    DbgPrint(L"  failed: Unable to adjust token privileges: %u\n", err);
    CloseHandle(token);
    return FALSE;
  }

  BOOL privAlreadyPresent = FALSE;
  for (unsigned int i = 0; i < oldPriv.PrivilegeCount; i++) {
    if (oldPriv.Privileges[i].Luid.HighPart == luid.HighPart &&
        oldPriv.Privileges[i].Luid.LowPart == luid.LowPart) {
      privAlreadyPresent = TRUE;
      break;
    }
  }
  DbgPrint(privAlreadyPresent ? L"  success: privilege already present\n"
                              : L"  success: privilege added\n");
  if (token)
    CloseHandle(token);
  return TRUE;
}

NTSTATUS CryptEnumStreams(
    CryptContext *con, LPCWSTR FileName, const CryptStreamSink *sink,
    PCryptStoreStreamName StoreStreamName,
    unordered_map<wstring, wstring> *pmap) {
  FileNameEnc filePath(con, FileName);
  HANDLE hFind;
  WIN32_FIND_STREAM_DATA findData = {};
  DWORD error;
  int count = 0;

  BOOL bFillOk = TRUE;

  DbgPrint(L"FindStreams :%s\n", FileName);

  if (rt_is_virtual_file(con, FileName)) {
    wcscpy_s(findData.cStreamName, L"::$DATA");
    if (rt_is_dir_iv_file(con, FileName)) {
      findData.StreamSize.QuadPart = DIR_IV_LEN;
    } else if (rt_is_name_file(con, FileName)) {
      BYTE dir_iv[DIR_IV_LEN];

      if (!derive_path_iv(con, FileName, dir_iv, TYPE_DIRIV)) {
        return CryptWinFspToNtStatus(ERROR_PATH_NOT_FOUND);
      }
      wstring storage, bare_filename;
      string actual_encrypted;
      if (!get_bare_filename(FileName, bare_filename))
        return CryptWinFspToNtStatus(ERROR_PATH_NOT_FOUND);
      const WCHAR *dname =
          encrypt_filename(con, dir_iv, bare_filename.c_str(), storage,
                           &actual_encrypted);
      if (!dname)
        return CryptWinFspToNtStatus(ERROR_PATH_NOT_FOUND);
      findData.StreamSize.QuadPart = actual_encrypted.length();
    } else {
      return CryptWinFspToNtStatus(ERROR_PATH_NOT_FOUND);
    }
    if (sink && *sink)
      bFillOk = (*sink)(findData) ? TRUE : FALSE;
    if (bFillOk && StoreStreamName && pmap) {
      StoreStreamName(&findData, findData.cStreamName, pmap);
    }

    DbgPrint(L"FindStreams on virtual file\n");
    return bFillOk ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
  }

  SetLastError(0);
  const WCHAR *encPath = static_cast<const WCHAR *>(filePath);
  if (!encPath) {
    error = GetLastError();
    return CryptWinFspToNtStatus(error ? error : ERROR_PATH_NOT_FOUND);
  }

  wstring encrypted_name;

  struct FindHandleGuard {
    HANDLE handle;
    explicit FindHandleGuard(HANDLE h) : handle(h) {}
    FindHandleGuard(const FindHandleGuard &) = delete;
    FindHandleGuard &operator=(const FindHandleGuard &) = delete;
    ~FindHandleGuard() {
      if (handle != INVALID_HANDLE_VALUE)
        FindClose(handle);
    }
  };

  hFind = FindFirstStreamW(encPath, FindStreamInfoStandard, &findData, 0);

  if (hFind == INVALID_HANDLE_VALUE) {
    error = GetLastError();
    if (error == ERROR_HANDLE_EOF || error == ERROR_INVALID_FUNCTION ||
        error == ERROR_INVALID_PARAMETER || error == ERROR_NOT_SUPPORTED) {
      DbgPrint(L"\tFindStreams return 0 entries in %s (err=%u)\n\n", FileName,
               error);
      return STATUS_SUCCESS;
    }
    DbgPrint(L"\tinvalid file handle. Error is %u\n\n", error);
    return CryptWinFspToNtStatus(error);
  }

  FindHandleGuard hFindGuard(hFind);

  do {
    DbgPrint(L"found stream %s\n", findData.cStreamName);
    encrypted_name = findData.cStreamName;
    SetLastError(0);
    if (!convert_find_stream_data(con, FileName, encPath, findData)) {
      error = GetLastError();
      DbgPrint(L"\tskipping unconvertible stream %s (err=%u)\n",
               encrypted_name.c_str(), error);
      continue;
    }
    DbgPrint(L"Stream %s size = %lld\n", findData.cStreamName,
             findData.StreamSize.QuadPart);
    if (sink && *sink)
      bFillOk = (*sink)(findData) ? TRUE : FALSE;
    if (!bFillOk) {
      return STATUS_BUFFER_OVERFLOW;
    }
    if (StoreStreamName && pmap) {
      StoreStreamName(&findData, encrypted_name.c_str(), pmap);
    }
    count++;
  } while (FindNextStreamW(hFind, &findData) != 0);

  error = GetLastError();

  if (error != ERROR_HANDLE_EOF) {
    DbgPrint(L"\tFindNextStreamW error. Error is %u\n\n", error);
    return CryptWinFspToNtStatus(error);
  }

  DbgPrint(L"\tFindStreams return %d entries in %s\n\n", count, FileName);

  return STATUS_SUCCESS;
}

int mount_crypt_fs(const WCHAR* mountpoint, const WCHAR *path,
                   const WCHAR *config_path, const WCHAR *password,
                   wstring &mes, bool reverse, bool readonly, const CryptMountOptions& opts) {
  mes.clear();

  if (config_path && *config_path == '\0')
    config_path = NULL;

  wstring normMountPoint = NormalizeWinFspMountPoint(mountpoint);
  if (!IsValidNormalizedMountPoint(normMountPoint)) {
    mes = LocUtils::GetStringFromResources(IDS_INVALID_MPOINT);
    return -1;
  }

  if (reverse) {
    mes = L"Reverse mode is not yet supported with the WinFsp backend.";
    return -1;
  }

  if (!EnsureWinFspLoaded()) {
    mes = L"Unable to load WinFsp. Please install WinFsp 2.0 or later.";
    return -1;
  }

  bool mount_point_is_a_dir = is_mountpoint_a_dir(normMountPoint.c_str());
  bool mount_dir_existed = false;

  if (mount_point_is_a_dir &&
      !IsSuitableWinFspMountDir(normMountPoint, mount_dir_existed, mes)) {
    return -1;
  }

  wstring dummy;
  bool already_mounted =
      MountPointManager::getInstance().find(normMountPoint.c_str(), dummy);

  if (already_mounted) {
    mes = LocUtils::GetStringFromResources(IDS_LETTER_MPOINT_ALREADY_USE);
    return -1;
  }

  int retval = 0;
  CryptThreadData *tdata = NULL;
  bool addedToManager = false;

  try {
    try {
      tdata = new CryptThreadData;
    } catch (...) {
    }

    if (!tdata) {
      mes = LocUtils::GetStringFromResources(IDS_FAILED_ALLOCATE_TDATA);
      throw(-1);
    }

    if (opts.encryptkeysinmemory) {
      tdata->con.m_encryptKeysInMemory = true;
      tdata->con.m_cacheKeysInMemory = opts.cachekeysinmemory;
      tdata->con.GetConfig()->m_keybuf_manager.Activate();
    }

    tdata->con.m_denyOtherSessions = opts.denyothersessions;
    tdata->con.m_denyServices = opts.denyservices;

    init_security_name_privilege();

    CryptContext *con = &tdata->con;

    con->m_bufferblocks = min(4096, max(1, opts.numbufferblocks));

    con->m_dir_iv_cache.SetTTL(opts.cachettl);
    con->m_case_cache.SetTTL(opts.cachettl);

    con->SetCaseSensitive(opts.caseinsensitive);

    con->m_delete_spurrious_files = opts.deletespurriousfiles;

    con->m_cache_ttl = opts.cachettl;

    con->m_multithreaded = opts.multithreaded;

    CryptConfig *config = con->GetConfig();

    config->m_basedir = prepare_basedir(path);
    config->m_mountpoint = normMountPoint;
    tdata->mountpoint = normMountPoint;

    if (!config->read(mes, config_path, reverse)) {
      if (mes.length() < 1) {
        mes = LocUtils::GetStringFromResources(IDS_UNABLE_LOAD_CONF);
      }
      throw(-1);
    }

    if (config->m_reverse) {
      mes = L"Reverse mode is not yet supported with the WinFsp backend.";
      throw(-1);
    }

    wstring config_error_mes;

    if (!config->check_config(config_error_mes)) {
      mes = &config_error_mes[0];
      throw(-1);
    }

    if (!config->decrypt_key(password)) {
      mes = LocUtils::GetStringFromResources(IDS_PASS_INCORRECT);
      throw(-1);
    }

    if (config->m_EMENames) {
      try {
        if (!con->InitEme(config->GetMasterKey(), config->m_HKDF)) {
          throw(-1);
        }
      } catch (...) {
        mes = LocUtils::GetStringFromResources(IDS_UNABLE_INIT_EME);
        throw(-1);
      }
    }

    if (config->m_AESSIV) {
      try {
        con->m_siv.SetKey(config->GetMasterKey(), 32, config->m_HKDF, config);
      } catch (...) {
        mes = LocUtils::GetStringFromResources(IDS_UNABLE_INIT_AESSIV);
        throw(-1);
      }
    }

    config->init_serial(con);

    WCHAR fs_name[256];
    fs_name[0] = L'\0';
    DWORD fs_flags = 0xffffffff;

    WCHAR rbuf[4];
    rbuf[0] = config->get_base_drive_letter();
    rbuf[1] = L':';
    rbuf[2] = L'\\';
    rbuf[3] = L'\0';

    BOOL bGotVI = FALSE;
    if (rbuf[0] != L'\0') {
      bGotVI = GetVolumeInformationW(rbuf, NULL, 0, NULL, NULL, &fs_flags,
                                     fs_name,
                                     static_cast<DWORD>(std::size(fs_name) - 1));
    }

    if (bGotVI) {
      const auto is_ntfs = !lstrcmpi(fs_name, L"NTFS");
      const size_t maxlength =
          is_ntfs ? MAX_VOLUME_NAME_LENGTH : MAX_FAT_VOLUME_NAME_LENGTH;

      if (opts.flushafterwrite.exFAT && !lstrcmpi(fs_name, L"exFAT")) {
        con->m_flushafterwrite = true;
      }
      if (opts.flushafterwrite.fat32 && !lstrcmpi(fs_name, L"FAT32")) {
        con->m_flushafterwrite = true;
      }
      if (opts.flushafterwrite.ntfs && !lstrcmpi(fs_name, L"NTFS")) {
        con->m_flushafterwrite = true;
      }
      if (opts.flushafterwrite.not_ntfs && lstrcmpi(fs_name, L"NTFS")) {
        con->m_flushafterwrite = true;
      }
      if (opts.flushafterwrite.sparse_files_not_supported &&
          !(fs_flags & FILE_SUPPORTS_SPARSE_FILES)) {
        con->m_flushafterwrite = true;
      }

      if (config->m_VolumeName.size() > maxlength)
        config->m_VolumeName.erase(maxlength, wstring::npos);

      if (fs_flags & FILE_READ_ONLY_VOLUME) {
        con->m_read_only = true;
      }
    } else {
      DWORD lasterr = GetLastError();
      DbgPrint(L"GetVolumeInformation failed, lasterr = %u\n", lasterr);
    }

    if (config->m_reverse || readonly) {
      con->m_read_only = true;
    } else if (opts.mountmanager) {
      DbgPrint(L"Mount Manager / Recycle Bin option is not yet supported with "
               L"the WinFsp backend\n");
    }

    const DWORD effectiveFlags =
        (bGotVI ? fs_flags : 0xffffffff) & ~config->m_fs_feature_disable_mask;

    // Keep CryptContext's case-insensitivity (CaseCache + NormalizedName) in
    // sync with WinFsp's CaseSensitiveSearch when the backing volume (e.g.
    // FAT32/exFAT) or FsFeatureDisableMask disables case-sensitive search.
    if (!config->m_PlaintextNames &&
        (effectiveFlags & FILE_CASE_SENSITIVE_SEARCH) == 0) {
      con->SetCaseSensitive(true);
    }

    con->m_delete_spurrious_files =
        con->m_delete_spurrious_files && !con->GetConfig()->m_PlaintextNames &&
        !con->GetConfig()->m_reverse;

    if (!con->FinalInitBeforeMounting(opts.cachekeysinmemory)) {
      mes = LocUtils::GetStringFromResources(IDS_FINAL_INIT_FAILED);
      throw(-1);
    }

    UINT64 volumeCreationTime = 0;
    if (!config->m_basedir.empty()) {
      wstring baseDirForOpen = config->m_basedir;
      if (baseDirForOpen.back() == L':') {
        baseDirForOpen.push_back(L'\\');
      }
      HANDLE hBase = CreateFileW(
          baseDirForOpen.c_str(), FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
          OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
      if (hBase != INVALID_HANDLE_VALUE) {
        FILETIME ftCreation = {};
        if (GetFileTime(hBase, &ftCreation, nullptr, nullptr)) {
          volumeCreationTime =
              (static_cast<UINT64>(ftCreation.dwHighDateTime) << 32) |
              ftCreation.dwLowDateTime;
        }
        CloseHandle(hBase);
      }
    }

    FSP_FSCTL_VOLUME_PARAMS volumeParams;
    memset(&volumeParams, 0, sizeof(volumeParams));
    volumeParams.SectorSize = 4096;
    volumeParams.SectorsPerAllocationUnit = 1;
    volumeParams.MaxComponentLength =
        (config->m_PlaintextNames || config->m_LongNames) ? 255 : 160;
    volumeParams.VolumeCreationTime = volumeCreationTime;
    volumeParams.VolumeSerialNumber = config->m_serial;
    volumeParams.FileInfoTimeout = 1000;
    // PlaintextNames delegates directly to the Windows backing filesystem, so
    // it must use case-insensitive FCB matching in WinFsp even though
    // CryptContext::IsCaseInsensitive() returns false for PlaintextNames.
    volumeParams.CaseSensitiveSearch =
        (!con->IsCaseInsensitive() && !config->m_PlaintextNames) ? 1 : 0;
    volumeParams.CasePreservedNames =
        (effectiveFlags & FILE_CASE_PRESERVED_NAMES) ? 1 : 0;
    volumeParams.UnicodeOnDisk =
        (effectiveFlags & FILE_UNICODE_ON_DISK) ? 1 : 0;
    volumeParams.PersistentAcls =
        (effectiveFlags & FILE_PERSISTENT_ACLS) ? 1 : 0;
#ifdef ENABLE_FILE_NAMED_STREAMS_FLAG
    volumeParams.NamedStreams =
        (effectiveFlags & FILE_NAMED_STREAMS) ? 1 : 0;
#endif
    volumeParams.ReadOnlyVolume = con->m_read_only ? 1 : 0;
    volumeParams.PostCleanupWhenModifiedOnly = 1;
    volumeParams.PassQueryDirectoryPattern = 0;
    volumeParams.FlushAndPurgeOnCleanup = 1;
    volumeParams.UmFileContextIsUserContext2 = 1;

    const WCHAR *targetFsName = (bGotVI && fs_name[0] != L'\0') ? fs_name : L"NTFS";
    wcsncpy_s(volumeParams.FileSystemName,
              std::size(volumeParams.FileSystemName), targetFsName, _TRUNCATE);

    NTSTATUS status = FspFileSystemCreate(
        const_cast<PWSTR>(L"" FSP_FSCTL_DISK_DEVICE_NAME),
        &volumeParams, &g_CryptWinFspInterface, &tdata->FileSystem);
    if (!NT_SUCCESS(status)) {
      mes = FormatMountFailedMessage(FspWin32FromNtStatus(status));
      throw(-1);
    }

    tdata->FileSystem->UserContext = con;

    if (mount_point_is_a_dir && mount_dir_existed) {
      // cppcryptfs historically expects an existing empty directory, whereas
      // WinFsp creates a junction at a non-existent path and deletes it upon
      // unmount. Save DACL, timestamps, and attributes before removing the
      // placeholder directory so ~CryptThreadData() can recreate it faithfully.
      DWORD dirAttrs = GetFileAttributesW(normMountPoint.c_str());
      CaptureMountDirDaclSd(normMountPoint, tdata->recreateMountDirDaclSd);
      HANDLE hDir = CreateFileW(
          normMountPoint.c_str(), FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
          OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      if (hDir != INVALID_HANDLE_VALUE) {
        if (GetFileTime(hDir, &tdata->recreateMountDirTimes[0],
                        &tdata->recreateMountDirTimes[1],
                        &tdata->recreateMountDirTimes[2])) {
          tdata->haveRecreateMountDirTimes = true;
        }
        CloseHandle(hDir);
      }
      if (dirAttrs != INVALID_FILE_ATTRIBUTES &&
          (dirAttrs & FILE_ATTRIBUTE_READONLY)) {
        DWORD cleared = dirAttrs & ~FILE_ATTRIBUTE_READONLY;
        SetFileAttributesW(normMountPoint.c_str(),
                           cleared ? cleared : FILE_ATTRIBUTE_NORMAL);
      }
      if (!RemoveDirectoryW(normMountPoint.c_str())) {
        DWORD err = GetLastError();
        if (dirAttrs != INVALID_FILE_ATTRIBUTES &&
            (dirAttrs & FILE_ATTRIBUTE_READONLY)) {
          SetFileAttributesW(normMountPoint.c_str(), dirAttrs);
        }
        mes = FormatMountFailedMessage(err);
        throw(-1);
      }
      tdata->recreateMountDirPath = normMountPoint;
      tdata->recreateMountDirAttrs = dirAttrs;
      tdata->recreateMountDirOnUnmount = true;
    }

    status = FspFileSystemSetMountPoint(tdata->FileSystem,
                                        &normMountPoint[0]);
    if (!NT_SUCCESS(status)) {
      mes = FormatMountFailedMessage(FspWin32FromNtStatus(status));
      throw(-1);
    }

    // MountPointManager owns tdata from this point on (even if add fails).
    if (!MountPointManager::getInstance().add(normMountPoint.c_str(), tdata)) {
      tdata = NULL;
      mes = LocUtils::GetStringFromResources(IDS_UNABLE_ADD_MPOINT);
      throw(-1);
    }
    addedToManager = true;

    status = FspFileSystemStartDispatcher(tdata->FileSystem,
                                          opts.multithreaded ? 0 : 1);
    if (!NT_SUCCESS(status)) {
      mes = FormatMountFailedMessage(FspWin32FromNtStatus(status));
      throw(-1);
    }
    tdata->dispatcherStarted = true;
  } catch (...) {
    retval = -1;
  }

  if (retval != 0) {
    if (addedToManager) {
      MountPointManager::getInstance().destroy(normMountPoint.c_str());
    } else if (tdata != NULL) {
      delete tdata;
    }
  }

  return retval;
}

BOOL unmount_crypt_fs(const WCHAR* mountpoint, bool wait, wstring& mes) {
  wstring mpstr;
  if (!MountPointManager::getInstance().find(mountpoint, mpstr)) {
    mes += LocUtils::GetStringFromResources(IDS_UNABLE_FIND_MPOINT);
    return FALSE;
  }

  CryptThreadData *tdata = MountPointManager::getInstance().get(mpstr.c_str());
  if (!tdata) {
    mes += LocUtils::GetStringFromResources(IDS_UNABLE_FIND_MPOINT);
    return FALSE;
  }

  if (tdata->FileSystem != nullptr && !tdata->stopInProgress) {
    FspFileSystemRemoveMountPoint(tdata->FileSystem);
  }

  if (wait) {
    SetLastError(0);
    BOOL res = MountPointManager::getInstance().wait_and_destroy(mpstr.c_str());
    if (!res) {
      DWORD err = GetLastError();
      if (err != 0) {
        wstring errStr = GetWindowsErrorString(err);
        CString strMsg;
        strMsg.Format(LocUtils::GetStringFromResources(IDS_WAIT_UNMOUNT_ERROR).c_str(),
                      errStr.c_str());
        mes += strMsg;
      } else {
        mes += LocUtils::GetStringFromResources(IDS_UNABLE_FIND_MPOINT);
      }
    }
    return res;
  }

  return TRUE;
}

bool unmount_all(bool wait)
{
  return MountPointManager::getInstance().unmount_all(wait);
}

BOOL wait_for_all_unmounted() {
  return MountPointManager::getInstance().wait_all_and_destroy();
}

int get_open_handle_count(const wchar_t* mountpoint)
{
  return MountPointManager::getInstance().get_open_handle_count(mountpoint);
}

bool get_open_handle_snapshots(const wchar_t *mountpoint,
                               vector<VolumeOpenHandlesSnapshot> &out)
{
  return MountPointManager::getInstance().get_open_handle_snapshots(mountpoint, out);
}

BOOL write_volume_name_if_changed(WCHAR dl, wstring& mes) {
  wstring fs_root;

  fs_root.push_back(dl);
  fs_root.push_back(':');

  CryptThreadData *tdata = MountPointManager::getInstance().get(fs_root.c_str());

  if (!tdata) {
    mes += LocUtils::GetStringFromResources(IDS_MPOINT_NOT_FOUND);
    return FALSE;
  }

  CryptContext *con = &tdata->con;

  if (!con) {
    mes += LocUtils::GetStringFromResources(IDS_MPOINT_NULL);
    return FALSE;
  }

  if (con->m_read_only || !CryptWinFspHasPendingVolumeLabelChange(con)) {
    return TRUE;
  }

  try {
    KeyDecryptor kdc(&con->GetConfig()->m_keybuf_manager);

    bool writeOk = true;
    if (CryptWinFspPersistVolumeLabelIfChanged(con, writeOk)) {
      if (!writeOk) {
        mes += LocUtils::GetStringFromResources(IDS_UNABLE_WRITE_NEW_VOL_NAME);
        return FALSE;
      }
    }
  } catch (...) {
    mes += LocUtils::GetStringFromResources(IDS_UNABLE_WRITE_NEW_VOL_NAME);
    return FALSE;
  }

  return TRUE;
}

BOOL have_security_name_privilege() {
  static BOOL bHaveName = FALSE;
  static BOOL bCheckedName = FALSE;

  if (!bCheckedName) {
    bHaveName = AddSeSecurityNamePrivilege();
    bCheckedName = TRUE;
    g_HasSeSecurityPrivilege = bHaveName;
  }

  return bHaveName;
}

void init_security_name_privilege() { have_security_name_privilege(); }

static int WINAPI crypt_fill_find_data_list(PWIN32_FIND_DATAW fdata,
                                            PWIN32_FIND_DATAW fdata_orig,
                                            void *dokan_cb, void *dokan_ctx) {
  UNREFERENCED_PARAMETER(dokan_cb);
  list<FindDataPair> *findDatas = (list<FindDataPair> *)dokan_ctx;

  FindDataPair pair;

  pair.fdata = *fdata;
  pair.fdata_orig = *fdata_orig;

  findDatas->push_back(pair);

  return 0;
}

wstring transform_path(const wchar_t* path, wstring& mes)
{
  vector<CryptThreadData*> tdatas;

  const auto fetch = [&tdatas](const wchar_t* p, CryptThreadData* td) -> bool {
    UNREFERENCED_PARAMETER(p);
    tdatas.push_back(td);
    return true;
  };

  MountPointManager::getInstance().apply(fetch);

  _locale_t locale = _create_locale(LC_ALL, "");

  if (locale == NULL) {
    mes = LocUtils::GetStringFromResources(IDS_CANNOT_CREATE_LOCALE);
    return L"";
  }

  bool encrypted = false;

  CryptThreadData* tdata = nullptr;
  for (auto td : tdatas) {
    auto mp = td->mountpoint.c_str();
    if (!_wcsnicmp_l(mp, path, wcslen(mp), locale)) {
      tdata = td;
      encrypted = false;
      break;
    } else if (!_wcsnicmp_l(td->con.GetConfig()->m_basedir.c_str(),
                            (wstring(L"\\\\?\\") + path).c_str(),
                            wcslen(td->con.GetConfig()->m_basedir.c_str()),
                            locale)) {
      tdata = td;
      encrypted = true;
      break;
    }
  }

  _free_locale(locale);

  if (!tdata) {
    mes = LocUtils::GetStringFromResources(IDS_NOT_FOUND_MPOINT_BASE_DIR);
    return L"";
  }

  wstring storage;
  if (encrypted) {
    auto p = path + tdata->con.GetConfig()->m_basedir.length() - (std::size(L"\\\\?\\") - 1);

    if (tdata->con.GetConfig()->m_reverse) {
      if (!encrypt_path(&tdata->con, p, storage)) {
        mes = LocUtils::GetStringFromResources(IDS_FAILED_CONVERT_PATH);
        return L"";
      }
    } else {
      if (!unencrypt_path(&tdata->con, p, storage)) {
        mes = LocUtils::GetStringFromResources(IDS_FAILED_UNENCRYPT_PATH);
        return L"";
      }
    }
    return tdata->mountpoint + storage;
  } else {
    auto p = path + tdata->mountpoint.length();
    FileNameEnc enc(&tdata->con, p, nullptr, false);
    auto pconv = static_cast<LPCWSTR>(enc);
    if (!pconv) {
      mes = LocUtils::GetStringFromResources(IDS_FAILED_ENCRYPT_PATH);
      return L"";
    }
    return pconv + std::size(L"\\\\?\\") - 1;
  }
}

BOOL list_files(const WCHAR *path, list<FindDataPair> &findDatas,
                wstring &err_mes) {
  err_mes = L"";

  if (!path) {
    err_mes = LocUtils::GetStringFromResources(IDS_PATH_NULL);
    return FALSE;
  }

  if (wcslen(path) > MAX_PATH - 1) {
    err_mes = LocUtils::GetStringFromResources(IDS_PATH_TOO_LONG);
    return FALSE;
  }

  WCHAR newpath[MAX_PATH + 1];

  if (!PathCanonicalize(newpath, path)) {
    err_mes = LocUtils::GetStringFromResources(IDS_FAILED_CANONICALIZE_PATH);
    return FALSE;
  }

  path = newpath;

  int dl = *path;

  if (dl < 'A' || dl > 'Z') {
    err_mes = LocUtils::GetStringFromResources(IDS_INVALID_DRIVE_LETTER);
    return FALSE;
  }

  if (wcslen(path) < 3) {
    err_mes = LocUtils::GetStringFromResources(IDS_PATH_TOO_SHORT);
    return FALSE;
  }

  if (path[1] != ':' || path[2] != '\\') {
    err_mes = LocUtils::GetStringFromResources(IDS_INVALID_PATH);
    return FALSE;
  }

  _locale_t locale = _create_locale(LC_ALL, "");

  if (locale == NULL) {
    err_mes = LocUtils::GetStringFromResources(IDS_CANNOT_CREATE_LOCALE);
    return FALSE;
  }

  CryptThreadData *tdata = NULL;

  auto findit = [&tdata, &path, &locale](const wchar_t *mp, CryptThreadData *td) -> bool {
    if (!_wcsnicmp_l(mp, path, wcslen(mp), locale)) {
      tdata = td;
      path += wcslen(mp);
      return false;
    } else {
      return true;
    }
  };

  MountPointManager::getInstance().apply(findit);

  _free_locale(locale);

  if (!tdata) {
    err_mes = LocUtils::GetStringFromResources(IDS_DRIVE_NOT_MOUNTED);
    return FALSE;
  }

  wstring find_path = path;

  if (find_path[0] != '\\') {
    find_path = L"\\" + find_path;
  }

  CryptContext *con = &tdata->con;

  FileNameEnc filePath(con, find_path.c_str());

  if (PathIsDirectory(filePath)) {
    if (find_files(con, filePath.CorrectCasePath(), filePath,
                   crypt_fill_find_data_list, NULL, &findDatas) != 0) {
      err_mes = LocUtils::GetStringFromResources(IDS_ERROR_LISTING_FILES);
      return FALSE;
    }
  } else if (PathFileExists(filePath)) {
    FindDataPair pair;
    memset(&pair, 0, sizeof(pair));

    wchar_t dl_colon[3];

    dl_colon[0] = static_cast<wchar_t>(dl);
    dl_colon[1] = ':';
    dl_colon[2] = '\0';

    wstring plain_path;

    plain_path += dl_colon;
    plain_path += filePath.CorrectCasePath();

    wcscpy_s(pair.fdata.cFileName, plain_path.c_str());
    wcscpy_s(pair.fdata_orig.cFileName,
             filePath + (wcslen(filePath) > 4 ? 4 : 0));

    findDatas.push_back(pair);
  } else {
    err_mes = LocUtils::GetStringFromResources(IDS_PATH_NOT_EXIST);
    return FALSE;
  }

  return TRUE;
}

bool get_dokany_version(wstring& ver, vector<int>& v)
{
  v.clear();
  ver.clear();

  HMODULE hWinFsp = EnsureWinFspLoaded();
  if (!hWinFsp) {
    return false;
  }

  // Prefer the numeric VS_FIXEDFILEINFO file version (e.g. 2.2.26323.0) over
  // WinFsp's year-based marketing ProductVersion (e.g. "2022.2" / "2026"),
  // falling back to FspVersion() if version resources are unavailable.
  if (GetFixedFileVersion(hWinFsp, v, ver)) {
    return true;
  }

  UINT32 fspVer = 0;
  if (NT_SUCCESS(FspVersion(&fspVer))) {
    int major = HIWORD(fspVer);
    int minor = LOWORD(fspVer);
    v = {major, minor, 0, 0};
    ver = to_wstring(major) + L"." + to_wstring(minor);
    return true;
  }

  return false;
}

bool check_dokany_version(wstring& mes)
{
  mes.clear();

  wstring ver;
  vector<int> v;
  if (!get_dokany_version(ver, v) || v.size() < 2) {
    mes = L"Unable to load WinFsp. Please install WinFsp 2.0 or later.";
    return false;
  }

  if (v[0] < 2) {
    mes = L"Incompatible WinFsp version (" + ver + L"). WinFsp 2.0 or later is required.";
    return false;
  }

  return true;
}

bool get_fs_info(const wchar_t *mountpoint, FsInfo& info)
{
  MountPointManager& mp_man = MountPointManager::getInstance();

  CryptThreadData *tdata = mp_man.get(mountpoint);
  if (!tdata) {
    return false;
  }

  tdata->con.GetFsInfo(info);

  return true;
}

void crypt_at_exit()
{
  KeyCache::GetInstance()->StopClearThread();

  const bool mountsStillStopping = !MountPointManager::getInstance().empty();
  if (mountsStillStopping) {
    DbgPrint(L"crypt_at_exit: unmount timed out with active stop thread(s); "
             L"terminating process to skip static teardown\n");
  }

  if (mountsStillStopping) {
    // A detached StopDispatcherOnce() thread is still blocked in
    // FspFileSystemStopDispatcher; skip fclose(g_DebugLogFile) (DbgPrint
    // already flushes each write) and terminate immediately so CRT/MFC static
    // destructors cannot destroy globals under live worker/dispatcher threads.
    // WinFsp FSD cleans up remaining volumes when the process terminates.
    TerminateProcess(GetCurrentProcess(), 0);
  }

  if (g_DebugLogFile) {
    FILE* fl = g_DebugLogFile;
    g_DebugLogFile = nullptr;
    fclose(fl);
  }
}

static void InitLogging()
{
  const WCHAR* logdir = L"C:\\cppcryptfslogs";

  if (!PathFileExists(logdir)) {
    CString strMsg;
    strMsg.Format(LocUtils::GetStringFromResources(IDS_UNABLE_INIT_LOGGING).c_str(), logdir);
    ::MessageBox(NULL, strMsg, AppDisplayName, MB_OK | MB_ICONEXCLAMATION);
    return;
  }

  auto pad2 = [](int n) {
    wchar_t buf[8];
    *buf = L'\0';
    swprintf_s(buf, L"%02d", n);
    return wstring(buf);
  };

  SYSTEMTIME st;
  memset(&st, 0, sizeof(st));
  GetLocalTime(&st);

  wstring year = to_wstring(st.wYear);
  wstring month = pad2(st.wMonth);
  wstring day = pad2(st.wDay);
  wstring hour = pad2(st.wHour);
  wstring minute = pad2(st.wMinute);
  wstring second = pad2(st.wSecond);

  wstring logname = wstring(logdir) + L"\\cppcryptfs-" + year + L"-" + month + L"-" + day + L"_" + hour + L"." + minute + L"." + second + L".log";

  const int result = _wfopen_s(&g_DebugLogFile, logname.c_str(), L"at+");

  if (result == 0) {
    CString strMsg;
    strMsg.Format(LocUtils::GetStringFromResources(IDS_LOGGING_TO_LOGNAME).c_str(), logname.c_str());
    ::MessageBox(NULL, strMsg, AppDisplayName, MB_OK | MB_ICONINFORMATION);
  } else {
    CString strMsg;
    strMsg.Format(LocUtils::GetStringFromResources(IDS_UNABLE_OPEN_LOGNAME).c_str(), logname.c_str());
    ::MessageBox(NULL, strMsg, AppDisplayName, MB_OK | MB_ICONERROR);
  }
}

void crypt_at_start()
{
  if (g_UseLogFile) {
    InitLogging();
  }

  if (ProcessIdToSessionId(GetCurrentProcessId(), &g_SessionId)) {
    g_GotSessionId = TRUE;
  }

  SetDbgVars(g_DebugMode, g_UseStdErr, g_UseLogFile, g_DebugLogFile);

  EnsureWinFspLoaded();
}

bool have_sessionid() noexcept
{
  return g_GotSessionId != FALSE;
}

DWORD get_sessionid() noexcept
{
  return g_SessionId;
}
