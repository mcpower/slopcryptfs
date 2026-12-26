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

#include <unordered_map>
#include <vector>
#include <mutex>
#include <shared_mutex>
#include <memory>
#include <cstdint>
#include <cstring>
#include <string>

using namespace std;

class CryptFileMutex {
private:
	// Each CryptFile holds one mode (shared for read, exclusive for write) from
	// Associate() until destruction; the outer mutex gives exclusive lockers fair entry.
	mutex m_outer_mutex;  
	shared_mutex m_inner_mutex;
public:
	void lock() 
	{
		lock_guard<mutex> lck(m_outer_mutex);
		m_inner_mutex.lock();		
	}

	void lock_shared() 
	{		
		lock_guard<mutex> lck(m_outer_mutex);
		m_inner_mutex.lock_shared();
	}

	void unlock() 
	{
		m_inner_mutex.unlock();
	}

	void unlock_shared() 
	{
		m_inner_mutex.unlock_shared();
	}

};

class CryptOpenFile {
private:
	CryptFileMutex m_mutex;
	unordered_map<HANDLE, DWORD> m_handles;
public:
	CryptOpenFile() = default;
	virtual ~CryptOpenFile() = default;

	CryptOpenFile(HANDLE h)
	{		
		m_handles[h] = 1;		
	}

	void MergeHandlesFrom(const CryptOpenFile& other)
	{
		if (this == &other) {
			return;
		}
		m_handles.reserve(m_handles.size() + other.m_handles.size());
		for (const auto& kv : other.m_handles) {
			m_handles[kv.first] += kv.second;
		}
	}

	bool Contains(HANDLE h) const
	{
		return m_handles.find(h) != m_handles.end();
	}

	void Open(HANDLE h)
	{
		auto it = m_handles.find(h);
		if (it == m_handles.end()) {
			m_handles[h] = 1;
		} else {
			it->second++;
		}
	}

	bool Close(HANDLE h)
	{
		auto it = m_handles.find(h);
		if (it == m_handles.end()) {
			return false;
		}

		it->second--;

		if (it->second == 0)
			m_handles.erase(h);

		return true;
	}

	bool Empty()
	{
		return m_handles.empty();
	}

	void LockShared()
	{
		m_mutex.lock_shared();
	}

	void UnlockShared()
	{
		m_mutex.unlock_shared();
	}

	void LockExclusive()
	{
		m_mutex.lock();
	}

	void UnlockExclusive()
	{
		m_mutex.unlock();
	}

	// disallow copying
	CryptOpenFile(CryptOpenFile const&) = delete;
	void operator=(CryptOpenFile const&) = delete;
};

class CryptOpenFiles {
private:
	struct CryptFileIdKey {
		ULONGLONG volume_serial = 0;
		BYTE file_id[16] = {};
		wstring stream_name;

		bool operator==(const CryptFileIdKey& other) const noexcept
		{
			return volume_serial == other.volume_serial &&
				memcmp(file_id, other.file_id, sizeof(file_id)) == 0 &&
				stream_name == other.stream_name;
		}
	};

	struct CryptFileIdKeyHash {
		static size_t combine(size_t seed, size_t v) noexcept
		{
			constexpr size_t kMagic =
				sizeof(size_t) >= 8 ? static_cast<size_t>(0x9e3779b97f4a7c15ULL)
				                    : static_cast<size_t>(0x9e3779b9U);
			return seed ^ (v + kMagic + (seed << 6) + (seed >> 2));
		}

		size_t operator()(const CryptFileIdKey& k) const noexcept
		{
			uint64_t lo = 0;
			uint64_t hi = 0;
			memcpy(&lo, k.file_id, sizeof(lo));
			memcpy(&hi, k.file_id + sizeof(lo), sizeof(hi));
			size_t h = hash<uint64_t>{}(lo);
			h = combine(h, hash<uint64_t>{}(hi));
			h = combine(h, hash<ULONGLONG>{}(k.volume_serial));
			if (!k.stream_name.empty()) {
				h = combine(h, hash<wstring>{}(k.stream_name));
			}
			return h;
		}
	};

	enum class VolumeIdMode {
		Unknown,
		LocalId,
		RemoteSmbId,
		PathFallback
	};

	enum class FileIdQueryStatus {
		Ok,
		UsePathFallback,
		IdQueryFailed
	};

	struct IdTable {
		mutex m_mutex;
		VolumeIdMode m_volume_mode = VolumeIdMode::Unknown;
		bool m_volume_is_refs = false;
		unordered_map<CryptFileIdKey, weak_ptr<CryptOpenFile>, CryptFileIdKeyHash> m_map;
		unordered_map<CryptOpenFile*, vector<CryptFileIdKey>> m_reverse_keys;
	};

	static FileIdQueryStatus QueryFileIdKey(const shared_ptr<IdTable>& tbl, HANDLE hfile, CryptFileIdKey& key);

	mutex m_mutex;
	unordered_map<wstring, shared_ptr<CryptOpenFile> > m_openfiles;
	shared_ptr<IdTable> m_id_table;
public:
	CryptOpenFiles();
	virtual ~CryptOpenFiles() = default;

	bool OpenFile(LPCWSTR path, HANDLE h);

	bool CloseFile(LPCWSTR path, HANDLE h);

	bool Rename(LPCWSTR from, LPCWSTR to, HANDLE h = INVALID_HANDLE_VALUE);

	bool RebindFileId(HANDLE hfile, const shared_ptr<CryptOpenFile>& entry);

	shared_ptr<CryptOpenFile> GetOpenFile(LPCWSTR path);

	shared_ptr<CryptOpenFile> GetOpenFile(HANDLE hfile, LPCWSTR fallbackPath);

	// disallow copying
	CryptOpenFiles(CryptOpenFiles const&) = delete;
	void operator=(CryptOpenFiles const&) = delete;
};
