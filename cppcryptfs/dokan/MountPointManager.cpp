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
#include "cryptdokan.h"
#include "cryptdokanpriv.h"
#include "cryptwinfsp_ops.h"
#include "context/cryptcontext.h"
#include "CryptThreadData.h"
#include "MountPointManager.h"
#include <unordered_map>
#include <string>
#include <crtdbg.h>


using namespace std;

MountPointManager::~MountPointManager()
{
	// should have already unmounted and destroyed everything
	// before exiting
	_ASSERT(m_tdatas.empty());
}

// MountPointManager becomes owner of tdata
bool MountPointManager::add(const wchar_t *mountpoint, CryptThreadData* tdata) 
{
	bool ok = true;
	try {
		wstring key = NormalizeWinFspMountPoint(mountpoint);
		auto emplaceRes = m_tdatas.emplace(key, tdata);
		_ASSERT(emplaceRes.second);  // that it wasn't already there
		if (!emplaceRes.second) {
			delete tdata;
			ok = false;
		}
	} catch (...) {
		delete tdata;
		ok = false;
	}
	return ok;
}

CryptThreadData *MountPointManager::get(const wchar_t *mountpoint) 
{
	wstring mpstr;
	if (!find(mountpoint, mpstr)) {
		return NULL;
	}
	auto it = m_tdatas.find(mpstr);
	if (it != m_tdatas.end()) {
		return it->second;
	} else {
		return NULL;
	}
}

bool MountPointManager::destroy(const wchar_t *mountpoint) 
{
	wstring mpstr;
	if (!find(mountpoint, mpstr)) {
		return false;
	}
	bool result = true;
	auto it = m_tdatas.find(mpstr);
	if (it != m_tdatas.end()) {
		CryptThreadData *td = it->second;
		m_tdatas.erase(it);
		delete td;
	} else {
		result = false;
	}
	return result;
}

BOOL MountPointManager::wait_and_destroy(const WCHAR* mountpoint) 
{
	wstring mpstr;

	if (!find(mountpoint, mpstr)) {
		return FALSE;
	}
	auto it = m_tdatas.find(mpstr);

	if (it == m_tdatas.end()) {
		return FALSE;
	}

	CryptThreadData *td = it->second;
	if (!td->BeginStopDispatcherAsync()) {
		// Fallback to synchronous teardown if event/thread creation fails.
		td->StopDispatcherOnce();
		return destroy(mpstr.c_str()) ? TRUE : FALSE;
	}
	if (td->stopDoneEvent != nullptr) {
		DWORD status = WaitForSingleObject(td->stopDoneEvent, UNMOUNT_TIMEOUT);
		if (status != WAIT_OBJECT_0) {
			if (status == WAIT_TIMEOUT) {
				SetLastError(ERROR_TIMEOUT);
			}
			// Keep td alive in m_tdatas so the background StopDispatcherOnce
			// thread cannot hit UAF and a retry can clean up once it unblocks.
			return FALSE;
		}
	}
	return destroy(mpstr.c_str()) ? TRUE : FALSE;
}


bool MountPointManager::unmount_all(bool wait)
{
	vector<wstring> mps;
	mps.reserve(m_tdatas.size());
	for (auto it = m_tdatas.begin(); it != m_tdatas.end(); ++it) {
		mps.push_back(it->first);
	}
	for (const auto& mp : mps) {
		wstring wmes;
		if (!unmount_crypt_fs(mp.c_str(), false, wmes)) {
			return false;
		}
	}
	bool result = true;
	if (wait) {
		result = this->wait_all_and_destroy() != FALSE;
	}
	return result;
}

BOOL MountPointManager::wait_all_and_destroy() {
	vector<wstring> mps;
	mps.reserve(m_tdatas.size());
	for (const auto& it : m_tdatas) {
		mps.push_back(it.first);
	}

	// Start dispatcher shutdown concurrently across all mounts so they share
	// one UNMOUNT_TIMEOUT budget rather than serializing timeouts.
	for (const auto& mp : mps) {
		auto it = m_tdatas.find(mp);
		if (it != m_tdatas.end()) {
			it->second->BeginStopDispatcherAsync();
		}
	}

	const ULONGLONG deadline = GetTickCount64() + UNMOUNT_TIMEOUT;
	BOOL allOk = TRUE;
	for (const auto& mp : mps) {
		auto it = m_tdatas.find(mp);
		if (it == m_tdatas.end()) {
			continue;
		}
		CryptThreadData *td = it->second;
		if (td->stopDoneEvent != nullptr) {
			const ULONGLONG now = GetTickCount64();
			const DWORD remaining = (now < deadline)
				? static_cast<DWORD>(deadline - now)
				: 0;
			DWORD status = WaitForSingleObject(td->stopDoneEvent, remaining);
			if (status != WAIT_OBJECT_0) {
				if (status == WAIT_TIMEOUT) {
					SetLastError(ERROR_TIMEOUT);
				}
				allOk = FALSE;
				continue;
			}
		} else if (td->dispatcherStarted) {
			td->StopDispatcherOnce();
		}
		if (!destroy(mp.c_str())) {
			allOk = FALSE;
		}
	}
	return allOk;
}

bool MountPointManager::find(const WCHAR * mountpoint, wstring & mpstr) const
{
	if (!mountpoint || mountpoint[0] == L'\0') {
		return false;
	}
	wstring norm = NormalizeWinFspMountPoint(mountpoint);
	auto it = m_tdatas.find(norm); 
	if (it != m_tdatas.end()) {
		mpstr = it->first;
		return true;
	}
	
	for (auto scan = m_tdatas.begin(); scan != m_tdatas.end(); ++scan) {
		if (!lstrcmpi(scan->first.c_str(), norm.c_str())) {
			mpstr = scan->first;
			return true;
		}
	}
	return false;
}

bool MountPointManager::get_path(const WCHAR *mountpoint, wstring& path)  const 
{
	wstring mpstr;
	if (!find(mountpoint, mpstr)) {
		return false;
	}
	auto it = m_tdatas.find(mpstr);
	if (it == m_tdatas.end()) {
		return false;
	}

	path = it->second->con.GetConfig()->m_basedir;

	// get rid of leading \\?\ for display
	if (!wcsncmp(path.c_str(), L"\\\\?\\", wcslen(L"\\\\?\\"))) {
		path = path.c_str() + wcslen(L"\\\\?\\");
	}
	return true;
}

void MountPointManager::get_mount_points(vector<wstring>& mps, function<bool(const wchar_t *)> filter) const
{
	for (auto it = m_tdatas.begin(); it != m_tdatas.end(); ++it) {
		if (filter) {
			if (filter(it->first.c_str())) {
				mps.push_back(it->first);
			}
		} else {
			mps.push_back(it->first);
		}
	}
}

void MountPointManager::apply(function<bool(const wchar_t*mountpoint, CryptThreadData*tdata)> f)
{
	for (auto it = m_tdatas.begin(); it != m_tdatas.end(); ++it) {
		if (!f(it->first.c_str(), it->second)) {
			return;
		}
	}
}


int MountPointManager::get_open_handle_count(const wchar_t *mountpoint) 
{
	int count = 0;

	if (!mountpoint) {
		for (auto& td : m_tdatas) {
			count += static_cast<int>(td.second->con.m_open_handles.size());
		}
	} else {
		wstring mpstr;
		if (!find(mountpoint, mpstr)) {
			return -1;
		}
		auto it = m_tdatas.find(mpstr);
		if (it == m_tdatas.end()) {
			return -1;
		}
		count = static_cast<int>(it->second->con.m_open_handles.size());
	}
	 
	return count;
}

bool MountPointManager::get_open_handle_snapshots(
	const wchar_t *mountpoint,
	vector<VolumeOpenHandlesSnapshot>& out) const
{
	out.clear();

	auto collect_one = [&out](const wstring& mp, CryptThreadData *td) {
		VolumeOpenHandlesSnapshot vol;
		vol.mountpoint = mp;
		if (td->FileSystem && td->FileSystem->VolumeName[0] != L'\0') {
			vol.volume_device_name = td->FileSystem->VolumeName;
		}
		vol.case_insensitive =
			td->con.IsCaseInsensitive() ||
			(td->con.GetConfig() && td->con.GetConfig()->m_PlaintextNames);
		auto snaps = CryptWinFspGetOpenHandles(&td->con);
		vol.handles.reserve(snaps.size());
		for (auto& s : snaps) {
			OpenHandleSnapshot item;
			item.plain_path = std::move(s.PlainPath);
			item.creator_pid = s.CreatorPid;
			item.opened_time_100ns = s.OpenedTime100ns;
			item.is_directory = s.IsDirectory;
			vol.handles.push_back(std::move(item));
		}
		out.push_back(std::move(vol));
	};

	if (!mountpoint) {
		out.reserve(m_tdatas.size());
		for (const auto& kv : m_tdatas) {
			collect_one(kv.first, kv.second);
		}
		return true;
	}

	wstring mpstr;
	if (!find(mountpoint, mpstr)) {
		return false;
	}
	auto it = m_tdatas.find(mpstr);
	if (it == m_tdatas.end()) {
		return false;
	}
	collect_one(it->first, it->second);
	return true;
}