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


#include "stdafx.h"
#include "openfiles.h"
#include "../util/util.h"
#include <cstddef>
#include <iterator>
#include <limits>
#include <vector>

namespace {

struct LastErrorGuard {
	DWORD saved;
	LastErrorGuard() noexcept : saved(::GetLastError()) {}
	~LastErrorGuard() noexcept { ::SetLastError(saved); }
	LastErrorGuard(const LastErrorGuard&) = delete;
	LastErrorGuard& operator=(const LastErrorGuard&) = delete;
};

bool EqualsOrdinalIgnoreCase(LPCWSTR a, int aLen, LPCWSTR b, int bLen) noexcept
{
	return ::CompareStringOrdinal(a, aLen, b, bLen, TRUE) == CSTR_EQUAL;
}

bool StripDataStreamSuffix(wstring& s)
{
	static constexpr WCHAR kDataSuffix[] = L":$DATA";
	constexpr int kDataSuffixLen = 6;
	if (s.size() > static_cast<size_t>(kDataSuffixLen) &&
		EqualsOrdinalIgnoreCase(s.c_str() + s.size() - kDataSuffixLen,
			kDataSuffixLen, kDataSuffix, kDataSuffixLen)) {
		s.resize(s.size() - kDataSuffixLen);
		return true;
	}
	return false;
}

bool NormalizePathKey(LPCWSTR path, wstring& out)
{
	if (!path) {
		return false;
	}

	wstring normalized(path);
	const size_t lastSlash = normalized.find_last_of(L'\\');
	const size_t compStart = (lastSlash == wstring::npos) ? 0 : (lastSlash + 1);
	const size_t colonPos = normalized.find(L':', compStart);
	if (colonPos != wstring::npos) {
		wstring streamPart = normalized.substr(colonPos);
		StripDataStreamSuffix(streamPart);
		if (streamPart.empty() || streamPart == L":") {
			normalized.resize(colonPos);
		} else {
			normalized.resize(colonPos);
			normalized += streamPart;
		}
	}

	return touppercase(normalized.c_str(), out);
}

bool IsInvalidFileId128(const BYTE *id, size_t len) noexcept
{
	bool allZero = true;
	bool allFF = true;
	for (size_t i = 0; i < len; ++i) {
		if (id[i] != 0) {
			allZero = false;
		}
		if (id[i] != 0xFF) {
			allFF = false;
		}
	}
	if (allZero || allFF) {
		return true;
	}
	// Also reject 64-bit FILE_INVALID_FILE_ID (UINT64_MAX in low 8 bytes, 0 in high 8 bytes).
	if (len == 16) {
		uint64_t lo = 0;
		uint64_t hi = 0;
		memcpy(&lo, id, sizeof(lo));
		memcpy(&hi, id + sizeof(lo), sizeof(hi));
		if (lo == UINT64_MAX && hi == 0) {
			return true;
		}
	}
	return false;
}

// WNNC_NET_SMB / WNNC_NET_LANMAN from <wnnc.h> / <winnetwk.h>.
constexpr DWORD kWnncNetSmb = 0x00020000;

bool ExtractNormalizedStreamName(HANDLE hfile, wstring& out_stream)
{
	alignas(FILE_NAME_INFO) BYTE stackBuf[1024];
	vector<BYTE> heapBuf;
	PFILE_NAME_INFO info = reinterpret_cast<PFILE_NAME_INFO>(stackBuf);
	DWORD bufSize = sizeof(stackBuf);
	info->FileNameLength = 0;

	constexpr int kMaxRetries = 8;
	bool ok = false;
	for (int attempt = 0; attempt < kMaxRetries; ++attempt) {
		if (::GetFileInformationByHandleEx(hfile, FileNameInfo, info, bufSize)) {
			ok = true;
			break;
		}
		if (::GetLastError() != ERROR_MORE_DATA) {
			return false;
		}
		const size_t headerSize = offsetof(FILE_NAME_INFO, FileName);
		const size_t reportedLen = info->FileNameLength;
		if (reportedLen > (std::numeric_limits<DWORD>::max)() - headerSize - sizeof(WCHAR)) {
			return false;
		}
		DWORD needed = static_cast<DWORD>(headerSize + reportedLen + sizeof(WCHAR));
		if (needed <= bufSize) {
			if (bufSize > (std::numeric_limits<DWORD>::max)() / 2) {
				return false;
			}
			needed = bufSize * 2;
		}
		heapBuf.resize(needed);
		info = reinterpret_cast<PFILE_NAME_INFO>(heapBuf.data());
		bufSize = needed;
		info->FileNameLength = 0;
	}

	if (!ok) {
		return false;
	}

	const size_t headerSize = offsetof(FILE_NAME_INFO, FileName);
	if (bufSize < headerSize || info->FileNameLength > bufSize - headerSize) {
		return false;
	}

	const size_t charCount = info->FileNameLength / sizeof(WCHAR);
	const WCHAR *name = info->FileName;

	size_t start = 0;
	for (size_t i = 0; i < charCount; ++i) {
		if (name[i] == L'\\') {
			start = i + 1;
		}
	}

	size_t colonPos = charCount;
	for (size_t i = start; i < charCount; ++i) {
		if (name[i] == L':') {
			colonPos = i;
			break;
		}
	}

	if (colonPos == charCount) {
		out_stream.clear();
		return true;
	}

	wstring raw(name + colonPos, charCount - colonPos);
	StripDataStreamSuffix(raw);

	if (raw.empty() || raw == L":") {
		out_stream.clear();
		return true;
	}

	return touppercase(raw.c_str(), out_stream);
}

} // namespace

// Volume ID capability is latched once per IdTable (assuming a single backing
// filesystem per mount without nested cross-volume junctions onto non-ID
// volumes).
CryptOpenFiles::FileIdQueryStatus CryptOpenFiles::QueryFileIdKey(
	const shared_ptr<IdTable>& tbl, HANDLE hfile, CryptFileIdKey& key)
{
	if (hfile == NULL || hfile == INVALID_HANDLE_VALUE) {
		return FileIdQueryStatus::IdQueryFailed;
	}

	VolumeIdMode mode = VolumeIdMode::Unknown;
	bool isReFS = false;
	{
		lock_guard<mutex> lock(tbl->m_mutex);
		mode = tbl->m_volume_mode;
		isReFS = tbl->m_volume_is_refs;
	}

	if (mode == VolumeIdMode::PathFallback) {
		return FileIdQueryStatus::UsePathFallback;
	}

	bool haveProbedIdInfo = false;
	FILE_ID_INFO probedIdInfo = {};

	if (mode == VolumeIdMode::Unknown) {
		DWORD fsFlags = 0;
		WCHAR fsName[64] = {};
		if (!::GetVolumeInformationByHandleW(hfile, nullptr, 0, nullptr, nullptr,
			&fsFlags, fsName, static_cast<DWORD>(std::size(fsName)))) {
			const DWORD err = ::GetLastError();
			if (err == ERROR_INVALID_FUNCTION || err == ERROR_NOT_SUPPORTED ||
				err == ERROR_INVALID_PARAMETER) {
				return FileIdQueryStatus::UsePathFallback;
			}
			// Fail closed on transient/access errors while still Unknown so an
			// early open cannot land in m_openfiles while later opens latch ID mode.
			return FileIdQueryStatus::IdQueryFailed;
		}
		isReFS = EqualsOrdinalIgnoreCase(fsName, -1, L"ReFS", -1);

		VolumeIdMode probedMode = VolumeIdMode::PathFallback;
		if ((fsFlags & FILE_SUPPORTS_OPEN_BY_FILE_ID) != 0) {
			probedMode = VolumeIdMode::LocalId;
		} else {
			// Remote SMB shares backed by NTFS/ReFS/CSVFS may omit
			// FILE_SUPPORTS_OPEN_BY_FILE_ID while providing valid 128-bit
			// FileIdInfo. Require WNNC_NET_SMB and valid FileIdInfo (never
			// fall back to 64-bit nFileIndex on remote volumes).
			FILE_REMOTE_PROTOCOL_INFO remoteInfo = {};
			if (::GetFileInformationByHandleEx(hfile, FileRemoteProtocolInfo,
				&remoteInfo, sizeof(remoteInfo)) &&
				remoteInfo.Protocol == kWnncNetSmb &&
				(EqualsOrdinalIgnoreCase(fsName, -1, L"NTFS", -1) ||
				 isReFS ||
				 EqualsOrdinalIgnoreCase(fsName, -1, L"CSVFS", -1))) {
				if (::GetFileInformationByHandleEx(hfile, FileIdInfo,
					&probedIdInfo, sizeof(probedIdInfo)) &&
					!IsInvalidFileId128(probedIdInfo.FileId.Identifier,
						sizeof(probedIdInfo.FileId.Identifier))) {
					probedMode = VolumeIdMode::RemoteSmbId;
					haveProbedIdInfo = true;
				}
			}
		}

		{
			lock_guard<mutex> lock(tbl->m_mutex);
			if (tbl->m_volume_mode == VolumeIdMode::Unknown) {
				tbl->m_volume_mode = probedMode;
				tbl->m_volume_is_refs = isReFS;
			}
			mode = tbl->m_volume_mode;
			isReFS = tbl->m_volume_is_refs;
		}

		if (mode == VolumeIdMode::PathFallback) {
			return FileIdQueryStatus::UsePathFallback;
		}
	}

	key.volume_serial = 0;
	memset(key.file_id, 0, sizeof(key.file_id));
	key.stream_name.clear();

	bool gotId = false;
	if (haveProbedIdInfo) {
		key.volume_serial = probedIdInfo.VolumeSerialNumber;
		memcpy(key.file_id, probedIdInfo.FileId.Identifier, sizeof(key.file_id));
		gotId = true;
	} else {
		FILE_ID_INFO idInfo = {};
		if (::GetFileInformationByHandleEx(hfile, FileIdInfo, &idInfo, sizeof(idInfo)) &&
			!IsInvalidFileId128(idInfo.FileId.Identifier, sizeof(idInfo.FileId.Identifier))) {
			key.volume_serial = idInfo.VolumeSerialNumber;
			memcpy(key.file_id, idInfo.FileId.Identifier, sizeof(key.file_id));
			gotId = true;
		} else if (mode == VolumeIdMode::LocalId && !isReFS) {
			// 64-bit nFileIndex fallback is restricted to local non-ReFS
			// FILE_SUPPORTS_OPEN_BY_FILE_ID volumes (never remote SMB or ReFS).
			BY_HANDLE_FILE_INFORMATION fi = {};
			if (::GetFileInformationByHandle(hfile, &fi) &&
				(fi.nFileIndexHigh != 0 || fi.nFileIndexLow != 0) &&
				!(fi.nFileIndexHigh == MAXDWORD && fi.nFileIndexLow == MAXDWORD)) {
				key.volume_serial = static_cast<ULONGLONG>(fi.dwVolumeSerialNumber);
				memcpy(key.file_id, &fi.nFileIndexLow, sizeof(fi.nFileIndexLow));
				memcpy(key.file_id + sizeof(fi.nFileIndexLow), &fi.nFileIndexHigh,
					sizeof(fi.nFileIndexHigh));
				gotId = true;
			}
		}
	}

	if (!gotId) {
		return FileIdQueryStatus::IdQueryFailed;
	}

	if (!ExtractNormalizedStreamName(hfile, key.stream_name)) {
		return FileIdQueryStatus::IdQueryFailed;
	}

	return FileIdQueryStatus::Ok;
}

CryptOpenFiles::CryptOpenFiles()
	: m_id_table(make_shared<IdTable>())
{
}


bool CryptOpenFiles::OpenFile(LPCWSTR path, HANDLE h)
{
	wstring ucpath;

	if (!NormalizePathKey(path, ucpath)) {
		assert(false);
		return false;
	}

	lock_guard<mutex> lock(m_mutex);

	auto it = m_openfiles.find(ucpath);

	if (it != m_openfiles.end()) {
		it->second->Open(h);
	} else {
		m_openfiles[ucpath] = make_shared<::CryptOpenFile>(h);
	}

	return true;
}

bool CryptOpenFiles::CloseFile(LPCWSTR path, HANDLE h)
{
	wstring ucpath;

	if (!NormalizePathKey(path, ucpath)) {
		assert(false);
		return false;
	}

	lock_guard<mutex> lock(m_mutex);

	auto it = m_openfiles.find(ucpath);

	if (it != m_openfiles.end()) {
		if (it->second->Close(h)) {
			if (it->second->Empty()) {
				m_openfiles.erase(it);
			}
			return true;
		}
	}

	// If another handle renamed the file while this handle remained open,
	// locate and remove this handle from its renamed entry to prevent leaks.
	for (auto scan = m_openfiles.begin(); scan != m_openfiles.end(); ++scan) {
		if (scan->second->Close(h)) {
			if (scan->second->Empty()) {
				m_openfiles.erase(scan);
			}
			return true;
		}
	}

	return true;
}

bool CryptOpenFiles::RebindFileId(HANDLE hfile, const shared_ptr<CryptOpenFile>& entry)
{
	if (!entry) {
		return false;
	}

	LastErrorGuard errGuard;
	shared_ptr<IdTable> tbl = m_id_table;

	// Query outside tbl->m_mutex so slow SMB handle queries do not stall other
	// files' GetOpenFile() lookups across the mount (WinFsp already serializes
	// renames under its exclusive namespace guard).
	CryptFileIdKey newKey;
	if (QueryFileIdKey(tbl, hfile, newKey) != FileIdQueryStatus::Ok) {
		return false;
	}

	lock_guard<mutex> lock(tbl->m_mutex);

	auto revIt = tbl->m_reverse_keys.find(entry.get());
	if (revIt == tbl->m_reverse_keys.end()) {
		// Entry belongs to the path-fallback table, not m_id_table.
		return false;
	}

	// Refuse to overwrite a different live owner at newKey (e.g., if a network
	// redirector omitted stream names from FileNameInfo, an ADS rebind must
	// not hijack the main stream's CryptOpenFile entry). Compare via
	// owner_before + expired() without calling weak_ptr::lock() under m_mutex.
	auto existingIt = tbl->m_map.find(newKey);
	if (existingIt != tbl->m_map.end() && !existingIt->second.expired()) {
		const bool sameOwner =
			!existingIt->second.owner_before(entry) &&
			!entry.owner_before(existingIt->second);
		if (!sameOwner) {
			DbgPrint(L"CryptOpenFiles::RebindFileId: target key already owned by another live CryptOpenFile\n");
			return false;
		}
	}

	// Allocate and bind newKey first for strong exception safety before mutating
	// or removing any prior keys.
	vector<CryptFileIdKey> nextKeys;
	nextKeys.push_back(newKey);
	tbl->m_map[newKey] = entry;

	for (const auto& oldKey : revIt->second) {
		if (oldKey == newKey) {
			continue;
		}
		auto mapIt = tbl->m_map.find(oldKey);
		if (mapIt != tbl->m_map.end()) {
			const bool sameOwner =
				!mapIt->second.owner_before(entry) &&
				!entry.owner_before(mapIt->second);
			if (mapIt->second.expired() || sameOwner) {
				tbl->m_map.erase(mapIt);
			}
		}
	}

	revIt->second.swap(nextKeys);
	return true;
}

shared_ptr<CryptOpenFile> CryptOpenFiles::GetOpenFile(HANDLE hfile, LPCWSTR fallbackPath)
{
	LastErrorGuard errGuard;
	shared_ptr<IdTable> tbl = m_id_table;
	CryptFileIdKey key;
	const FileIdQueryStatus qst = QueryFileIdKey(tbl, hfile, key);
	if (qst == FileIdQueryStatus::Ok) {
		{
			lock_guard<mutex> lock(tbl->m_mutex);
			auto it = tbl->m_map.find(key);
			if (it != tbl->m_map.end()) {
				if (auto existing = it->second.lock()) {
					return existing;
				}
			}
		}

		// Construct outside tbl->m_mutex so control-block allocation failure
		// cannot invoke the deleter while tbl->m_mutex is held. The deleter
		// cleans m_reverse_keys/m_map before `delete p` so address reuse cannot
		// collide with a live entry, and runs `delete p` outside tbl->m_mutex.
		weak_ptr<IdTable> weakTbl(tbl);
		auto deleter = [weakTbl](CryptOpenFile* p) {
			if (auto t = weakTbl.lock()) {
				lock_guard<mutex> lock(t->m_mutex);
				auto revIt = t->m_reverse_keys.find(p);
				if (revIt != t->m_reverse_keys.end()) {
					for (const auto& k : revIt->second) {
						auto it = t->m_map.find(k);
						if (it != t->m_map.end() && it->second.expired()) {
							t->m_map.erase(it);
						}
					}
					t->m_reverse_keys.erase(revIt);
				}
			}
			delete p;
		};
		shared_ptr<CryptOpenFile> candidate(new CryptOpenFile(), std::move(deleter));

		// Declared before lock_guard so tbl->m_mutex unlocks before candidate
		// is destroyed if another thread won the race or map insertion throws.
		shared_ptr<CryptOpenFile> winner;
		{
			lock_guard<mutex> lock(tbl->m_mutex);
			auto it = tbl->m_map.find(key);
			if (it != tbl->m_map.end()) {
				winner = it->second.lock();
			}
			if (!winner) {
				// Record reverse key before m_map so if m_map insertion throws,
				// candidate's deleter still cleans up m_reverse_keys.
				tbl->m_reverse_keys[candidate.get()].push_back(key);
				tbl->m_map[key] = candidate;
				winner = std::move(candidate);
			}
		}
		return winner;
	}

	if (qst == FileIdQueryStatus::IdQueryFailed) {
		// Volume is latched as ID-capable: fail closed rather than silently
		// splitting locks onto the path-keyed table.
		DbgPrint(L"CryptOpenFiles::GetOpenFile: FileId query failed on ID-capable volume (err=%u)\n",
			::GetLastError());
		return nullptr;
	}

	return fallbackPath ? GetOpenFile(fallbackPath) : nullptr;
}

shared_ptr<CryptOpenFile> CryptOpenFiles::GetOpenFile(LPCWSTR path)
{
	wstring ucpath;

	if (!NormalizePathKey(path, ucpath)) {
		return nullptr;
	}

	lock_guard<mutex> lock(m_mutex);

	auto it = m_openfiles.find(ucpath);

	if (it == m_openfiles.end()) {
		return nullptr;
	}

	return it->second;
}

bool CryptOpenFiles::Rename(LPCWSTR from, LPCWSTR to, HANDLE h)
{
	wstring ucfrom;
	wstring ucto;

	if (!NormalizePathKey(from, ucfrom)) {
		return false;
	}

	if (!NormalizePathKey(to, ucto)) {
		return false;
	}

	lock_guard<mutex> lock(m_mutex);

	auto it_from = m_openfiles.find(ucfrom);
	if (h != INVALID_HANDLE_VALUE && h != NULL &&
		(it_from == m_openfiles.end() || !it_from->second->Contains(h))) {
		for (auto scan = m_openfiles.begin(); scan != m_openfiles.end(); ++scan) {
			if (scan->second->Contains(h)) {
				it_from = scan;
				break;
			}
		}
	}

	if (it_from == m_openfiles.end()) {
		return false;
	}

	auto entry = it_from->second;

	auto it_to = m_openfiles.find(ucto);

	if (it_to != m_openfiles.end()) {
		if (it_to != it_from) {
			// Keep the moved source's CryptOpenFile at ucto so existing cached
			// handles on `from` and new opens of `to` share the same mutex.
			entry->MergeHandlesFrom(*it_to->second);
			it_to->second = entry;
			m_openfiles.erase(it_from);
		}
		return true;
	}

	// Insert ucto before erasing oldKey so bad_alloc does not drop the entry.
	wstring oldKey = it_from->first;
	m_openfiles[ucto] = entry;
	m_openfiles.erase(oldKey);

	return true;
}
