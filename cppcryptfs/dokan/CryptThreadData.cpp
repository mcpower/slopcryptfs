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

#include "CryptThreadData.h"
#include "cryptwinfsp_ops.h"
#include "util/util.h"
#include <thread>

void CryptThreadData::StopDispatcherOnce()
{
	if (FileSystem != nullptr && dispatcherStarted) {
		dispatcherStarted = false;
		FspFileSystemStopDispatcher(FileSystem);
		// Persist any pending Explorer volume label change now that all
		// dispatcher threads have stopped (covers dir mounts and OnEndSession).
		// Check dirty state before entering KeyDecryptor so normal unmounts and
		// OnEndSession (after KeyCache::Disable) avoid unnecessary DPAPI calls,
		// and guard against exceptions since this runs from ~CryptThreadData().
		if (!con.m_read_only && con.GetConfig() != nullptr &&
		    CryptWinFspHasPendingVolumeLabelChange(&con)) {
			try {
				KeyDecryptor kdc(&con.GetConfig()->m_keybuf_manager);
				bool writeOk = true;
				if (CryptWinFspPersistVolumeLabelIfChanged(&con, writeOk) && !writeOk) {
					DbgPrint(L"Failed to persist updated volume label on unmount\n");
				}
			} catch (...) {
				DbgPrint(L"Exception while persisting updated volume label on unmount\n");
			}
		}
	}
}

bool CryptThreadData::BeginStopDispatcherAsync()
{
	if (stopInProgress) {
		return true;
	}
	if (FileSystem == nullptr || !dispatcherStarted) {
		return true;
	}
	HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	if (ev == nullptr) {
		return false;
	}
	stopDoneEvent = ev;
	stopInProgress = true;
	try {
		std::thread([this, ev]() {
			this->StopDispatcherOnce();
			SetEvent(ev);
		}).detach();
		return true;
	} catch (...) {
		stopInProgress = false;
		stopDoneEvent = nullptr;
		CloseHandle(ev);
		return false;
	}
}

CryptThreadData::~CryptThreadData()
{
	StopDispatcherOnce();
	if (stopDoneEvent != nullptr) {
		CloseHandle(stopDoneEvent);
		stopDoneEvent = nullptr;
	}
	if (FileSystem != nullptr) {
		FspFileSystemRemoveMountPoint(FileSystem);
		FspFileSystemDelete(FileSystem);
		FileSystem = nullptr;
	}
	CryptWinFspCleanupVolumeState(&con);
	if (recreateMountDirOnUnmount) {
		const wstring &dirToCreate =
			!recreateMountDirPath.empty() ? recreateMountDirPath : mountpoint;
		if (!dirToCreate.empty()) {
			SECURITY_ATTRIBUTES sa = {};
			SECURITY_ATTRIBUTES *pSa = nullptr;
			if (!recreateMountDirDaclSd.empty() &&
			    IsValidSecurityDescriptor(recreateMountDirDaclSd.data())) {
				sa.nLength = sizeof(sa);
				sa.lpSecurityDescriptor = recreateMountDirDaclSd.data();
				sa.bInheritHandle = FALSE;
				pSa = &sa;
			}
			bool created = false;
			DWORD err = ERROR_SUCCESS;
			// Retry on ERROR_ACCESS_DENIED / ERROR_SHARING_VIOLATION in case
			// Explorer/AV briefly holds the deleted junction reparse point
			// (STATUS_DELETE_PENDING) right after FspFileSystemRemoveMountPoint.
			// Do not fall back to a nullptr SD when a custom/protected DACL was
			// saved, so transient deletion delays never weaken directory ACLs.
			for (int attempt = 0; attempt < 20; ++attempt) {
				if (CreateDirectoryW(dirToCreate.c_str(), pSa)) {
					created = true;
					break;
				}
				err = GetLastError();
				if (err == ERROR_ALREADY_EXISTS) {
					break;
				}
				if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION) {
					Sleep(50);
					continue;
				}
				break;
			}
			if (created) {
				if (haveRecreateMountDirTimes) {
					HANDLE hDir = CreateFileW(
						dirToCreate.c_str(), FILE_WRITE_ATTRIBUTES,
						FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
						nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
						nullptr);
					if (hDir != INVALID_HANDLE_VALUE) {
						SetFileTime(hDir, &recreateMountDirTimes[0],
							&recreateMountDirTimes[1],
							&recreateMountDirTimes[2]);
						CloseHandle(hDir);
					}
				}
				if (recreateMountDirAttrs != INVALID_FILE_ATTRIBUTES) {
					DWORD restoreAttrs = recreateMountDirAttrs &
						~(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT);
					if (restoreAttrs != 0) {
						SetFileAttributesW(dirToCreate.c_str(), restoreAttrs);
					}
				}
			} else if (err != ERROR_ALREADY_EXISTS) {
				DbgPrint(L"Failed to recreate mount directory %s, err = %u\n",
					dirToCreate.c_str(), err);
			}
		}
		recreateMountDirOnUnmount = false;
	}
}
