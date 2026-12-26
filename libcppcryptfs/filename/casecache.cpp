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

/* 

	When we are in case-insensitive mode, the case cache is used as follows:

	Input paths are converted to all uppercase.  

	The uppercase directory part of the path is used as the key to look up in the case cache.  

	If the directory is found, then the uppercase filename is used to lookup in the map of filenames
	for that directory.  Then the proper case path is returned.  If the file is not found,
	then the filename as passed by the caller is appeneded to the correct-case
	directory path.

	Then the (correct-case) path is encrypted before use.

	When a directory is renamed, then all the paths in the cache that contain it must be modified.

	The information is stored per-directory.  A whole directory is either present or not present.

*/

#include "stdafx.h"
#include <memory>
#include "casecache.h"
#include "util/util.h"
#include "util/fileutil.h"
#include "context/cryptcontext.h"
#include "cryptfilename.h"

CaseCacheNode::CaseCacheNode() 
{
	m_timestamp = 0;

	memset(&m_filetime, 0, sizeof(m_filetime));
}

CaseCacheNode::~CaseCacheNode() 
{

}

CaseCache::CaseCache()
{
	m_ttl = 0;

	m_hits = 0;
	m_lookups = 0;
	m_next_enum_id = 0;

	m_map.reserve(CASE_CACHE_ENTRIES);

	InitializeCriticalSection(&m_crit);
}


CaseCache::~CaseCache()
{
	for (auto it = m_lru_list.begin(); it != m_lru_list.end(); ++it) {
		CaseCacheNode *node = *it;
		delete node;
	}

	for (auto it = m_spare_node_list.begin(); it != m_spare_node_list.end(); ++it) {
		CaseCacheNode *node = *it;
		delete node;
	}

	DeleteCriticalSection(&m_crit);
}

void CaseCache::lock()
{
	EnterCriticalSection(&m_crit);
}

void CaseCache::unlock()
{
	LeaveCriticalSection(&m_crit);
}

bool CaseCache::check_node_clean(CaseCacheNode *node)
{

	if (!m_ttl || (GetTickCount64() - node->m_timestamp < m_ttl))
		return true;

	wstring enc_path;

	if (!encrypt_path(m_con, node->m_path.c_str(), enc_path, NULL)) 
		return false;

	HANDLE hFile = CreateFile(enc_path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
		OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);

	if (hFile == INVALID_HANDLE_VALUE)
		return false;

	FILETIME LastWriteTime;

	BOOL bResult = GetFileTime(hFile, NULL, NULL, &LastWriteTime);

	CloseHandle(hFile);

	if (!bResult)
		return false;

	bResult = CompareFileTime(&node->m_filetime, &LastWriteTime) >= 0;

	if (bResult) {
		node->m_timestamp = GetTickCount64();
		return true;
	} else {
		return false;
	}
}

void CaseCache::update_lru(CaseCacheNode *node)
{
	// if node isn't already at front of list, move it to the front without allocating
	if (node->m_list_it != m_lru_list.begin()) {
		m_lru_list.splice(m_lru_list.begin(), m_lru_list, node->m_list_it);
	}
}

static void strip_trailing_backslashes_inplace(wstring& path) noexcept
{
	size_t len = path.length();
	while (len > 1 && path[len - 1] == L'\\') {
		--len;
	}
	if (len != path.length()) {
		path.resize(len);
	}
}

static bool extract_normalized_parent(const wstring& norm_path, wstring& parent)
{
	if (!get_dir_and_file_from_path(norm_path.c_str(), &parent, NULL))
		return false;
	strip_trailing_backslashes_inplace(parent);
	return parent != norm_path;
}

static bool is_same_or_descendant_path(const wstring& candidate, const wstring& prefix) noexcept
{
	if (prefix.empty())
		return false;
	if (prefix == L"\\")
		return !candidate.empty() && candidate[0] == L'\\';
	size_t plen = prefix.length();
	if (candidate.length() < plen)
		return false;
	if (wcsncmp(candidate.c_str(), prefix.c_str(), plen) != 0)
		return false;
	return candidate.length() == plen || candidate[plen] == L'\\';
}

void CaseCache::invalidate_dir_locked(const wstring& ucdir)
{
	for (auto& kv : m_active_enums) {
		if (kv.second.ucdir == ucdir) {
			kv.second.invalidated = true;
		}
	}
}

void CaseCache::invalidate_dir_and_parent_locked(const wstring& ucpath, const wstring *parent)
{
	invalidate_dir_locked(ucpath);
	if (parent) {
		invalidate_dir_locked(*parent);
	}
}

void CaseCache::invalidate_subtree_and_parent_locked(const wstring& ucpath, const wstring *parent)
{
	for (auto& kv : m_active_enums) {
		if (is_same_or_descendant_path(kv.second.ucdir, ucpath) ||
			(parent && kv.second.ucdir == *parent)) {
			kv.second.invalidated = true;
		}
	}
}

ULONGLONG CaseCache::begin_enum(LPCWSTR dirpath)
{
	wstring ucdir;

	try {
		if (!touppercase(dirpath, ucdir))
			return 0;
		strip_trailing_backslashes_inplace(ucdir);
	} catch (...) {
		return 0;
	}

	LockGuard guard(this);

	ULONGLONG token = ++m_next_enum_id;
	if (token == 0) {
		token = ++m_next_enum_id;
	}

	try {
		m_active_enums.emplace(token, CaseCacheActiveEnum{ std::move(ucdir), false });
	} catch (...) {
		token = 0;
	}

	return token;
}

void CaseCache::cancel_enum(ULONGLONG enum_token)
{
	if (enum_token == 0)
		return;

	LockGuard guard(this);
	m_active_enums.erase(enum_token);
}

bool CaseCache::store_locked(const wstring& key, LPCWSTR dirpath, const list<wstring>& files)
{
	bool bRet = true;

	try {
		// Build the new file map and normalized path before mutating cache state
		// so any allocation or touppercase failure leaves the cache intact.
		unordered_map<wstring, wstring> new_files;
		new_files.reserve(files.size());
		wstring ucfile;
		for (auto it = files.begin(); it != files.end(); ++it) {
			if (!touppercase(it->c_str(), ucfile)) {
				return false;
			}
			new_files.insert(make_pair(ucfile, *it));
		}
		wstring new_path = dirpath;
		strip_trailing_backslashes_inplace(new_path);

		auto existing = m_map.find(key);

		if (existing == m_map.end()) {
			CaseCacheNode *node = NULL;
			unique_ptr<CaseCacheNode> fresh_node;
			bool evict_lru = (m_map.size() >= CASE_CACHE_ENTRIES && !m_lru_list.empty());

			if (evict_lru) {
				node = m_lru_list.back();
			} else if (!m_spare_node_list.empty()) {
				node = m_spare_node_list.front();
			} else {
				fresh_node.reset(new CaseCacheNode);
				node = fresh_node.get();
			}

			// Allocate key copy, list node, and map slot before committing.
			wstring key_copy = key;
			list<CaseCacheNode*> single_list;
			single_list.push_front(node);
			m_map.emplace(key, node);

			if (evict_lru) {
				m_map.erase(node->m_key);
				m_lru_list.pop_back();
			} else if (fresh_node) {
				fresh_node.release();
			} else {
				m_spare_node_list.pop_front();
			}

			node->m_key.swap(key_copy);
			node->m_path.swap(new_path);
			node->m_files.swap(new_files);
			node->m_timestamp = GetTickCount64();
			GetSystemTimeAsFileTime(&node->m_filetime);
			m_lru_list.splice(m_lru_list.begin(), single_list);
			node->m_list_it = m_lru_list.begin();
		} else {
			CaseCacheNode *node = existing->second;
			node->m_files.swap(new_files);
			node->m_path.swap(new_path);
			node->m_timestamp = GetTickCount64();
			GetSystemTimeAsFileTime(&node->m_filetime);
			update_lru(node);
		}
	} catch (...) {
		bRet = false;
	}

	return bRet;
}

bool CaseCache::store(LPCWSTR dirpath, const list<wstring>& files)
{
	wstring key;

	if (!touppercase(dirpath, key))
		return false;

	strip_trailing_backslashes_inplace(key);

	LockGuard guard(this);
	invalidate_dir_locked(key);
	return store_locked(key, dirpath, files);
}

bool CaseCache::store_if_unchanged(LPCWSTR dirpath, const list<wstring>& files, ULONGLONG enum_token)
{
	if (enum_token == 0)
		return false;

	wstring expected_key;

	try {
		if (!touppercase(dirpath, expected_key)) {
			cancel_enum(enum_token);
			return false;
		}
		strip_trailing_backslashes_inplace(expected_key);
	} catch (...) {
		cancel_enum(enum_token);
		return false;
	}

	LockGuard guard(this);

	auto eit = m_active_enums.find(enum_token);
	if (eit == m_active_enums.end()) {
		return false;
	}

	wstring key = std::move(eit->second.ucdir);
	bool invalidated = eit->second.invalidated;
	m_active_enums.erase(eit);

	if (invalidated || key != expected_key) {
		return false;
	}

	// Any older concurrent enumeration on the same directory may have captured
	// an earlier view than this snapshot; prevent it from overwriting us.
	for (auto& kv : m_active_enums) {
		if (kv.first < enum_token && kv.second.ucdir == key) {
			kv.second.invalidated = true;
		}
	}

	return store_locked(key, dirpath, files);
}

bool CaseCache::store(LPCWSTR dirpath, LPCWSTR file)
{
	bool bRet = true;

	wstring key;

	if (!touppercase(dirpath, key))
		return false;

	strip_trailing_backslashes_inplace(key);

	LockGuard guard(this);

	invalidate_dir_locked(key);

	try {

		auto it = m_map.find(key);

		if (it == m_map.end()) {
			bRet = false;
		} else {

			CaseCacheNode *node = it->second;

			wstring file_without_stream;

			bool have_stream = get_file_stream(file, &file_without_stream, NULL);

			wstring ucfile;

			if (!touppercase(file_without_stream.c_str(), ucfile)) {
				throw(-1);
			}

			if (have_stream) {
				node->m_files.insert(make_pair(ucfile, file_without_stream.c_str()));
			} else {
				node->m_files.insert_or_assign(ucfile, file_without_stream.c_str());
			}
		}

	} catch (...) {
		bRet = false;
	}

	return bRet;
}

bool CaseCache::store(LPCWSTR filepath)
{
	wstring norm_path = filepath;
	strip_trailing_backslashes_inplace(norm_path);

	wstring dir;
	wstring file;

	if (!get_dir_and_file_from_path(norm_path.c_str(), &dir, &file) || file.empty())
		return false;

	return store(dir.c_str(), file.c_str());
}


int CaseCache::lookup(LPCWSTR path, wstring& result_path, bool force_not_found)
{

	if (!wcscmp(path, L"\\") || !wcscmp(path, L"\\*")) {
		result_path = path;
		return CASE_CACHE_FOUND;
	}

	int ret;

	wstring dir;
	wstring file;

	if (!get_dir_and_file_from_path(path, &dir, &file))
		return CASE_CACHE_ERROR;

	wstring ucdir;
	wstring ucfile;

	if (!touppercase(dir.c_str(), ucdir))
		return CASE_CACHE_ERROR;

	strip_trailing_backslashes_inplace(ucdir);

	wstring file_without_stream;
	wstring stream;

	get_file_stream(file.c_str(), &file_without_stream, &stream);

	if (!touppercase(file_without_stream.c_str(), ucfile))
		return CASE_CACHE_ERROR;

	LockGuard guard(this);

	m_lookups++;

	try {

		auto it = m_map.find(ucdir);

		if (it == m_map.end()) {
			ret = CASE_CACHE_MISS;
		} else {

			CaseCacheNode *node = it->second;

			if (!check_node_clean(node)) {
				invalidate_dir_locked(ucdir);
				remove_node(it);
				ret = CASE_CACHE_MISS;
			} else {

				update_lru(node);

				auto nit = force_not_found ? node->m_files.end() :  node->m_files.find(ucfile);

				bool isRoot = wcscmp(node->m_path.c_str(), L"\\") == 0;

				if (nit != node->m_files.end()) {
					result_path = node->m_path + (isRoot ? L"" : L"\\") + nit->second + stream;
					ret = CASE_CACHE_FOUND;
					m_hits++;
				} else {
					result_path = node->m_path + (isRoot ? L"" : L"\\") + file_without_stream.c_str() + stream;
					ret = CASE_CACHE_NOT_FOUND;
				}
			}
		}
	
	} catch (int err) {
		ret = err;
	} catch (...) {
		ret = CASE_CACHE_ERROR;
	}

	return ret;
}

bool CaseCache::remove(LPCWSTR path, LPCWSTR file)
{
	if (get_file_stream(file, NULL, NULL))
		return true;

	wstring ucdir;
	wstring ucfile;

	if (!touppercase(path, ucdir))
		return false;

	strip_trailing_backslashes_inplace(ucdir);

	if (!touppercase(file, ucfile))
		return false;

	bool bRet = true;

	LockGuard guard(this);

	invalidate_dir_locked(ucdir);

	try {

		auto it = m_map.find(ucdir);

		if (it == m_map.end()) {
			bRet = false;
		} else {
			CaseCacheNode *node = it->second;

			auto nit = node->m_files.find(ucfile);

			if (nit == node->m_files.end()) {
				bRet = false;
			} else {
				node->m_files.erase(nit);
			}
		}
	
	} catch (...) {
		bRet = false;
	}

	return bRet;
}

bool CaseCache::remove(LPCWSTR path)
{
	wstring norm_path = path;
	strip_trailing_backslashes_inplace(norm_path);

	wstring dir;
	wstring file;

	if (!get_dir_and_file_from_path(norm_path.c_str(), &dir, &file) || file.empty())
		return false;

	return remove(dir.c_str(), file.c_str());
}

void CaseCache::remove_node(unordered_map<wstring, CaseCacheNode *>::iterator it)
{
	CaseCacheNode *node = it->second;

	m_map.erase(it);

	node->m_files.clear();

	m_spare_node_list.splice(m_spare_node_list.begin(), m_lru_list, node->m_list_it);
}

bool CaseCache::purge(LPCWSTR path)
{
	bool bRet = true;

	wstring ucpath;

	if (!touppercase(path, ucpath))
		return false;

	strip_trailing_backslashes_inplace(ucpath);

	wstring parent;
	wstring file;
	bool has_parent = get_dir_and_file_from_path(ucpath.c_str(), &parent, &file);
	if (has_parent) {
		strip_trailing_backslashes_inplace(parent);
		has_parent = (parent != ucpath);
	}
	bool erase_parent_file = has_parent && !file.empty() &&
		!get_file_stream(file.c_str(), NULL, NULL);

	LockGuard guard(this);

	invalidate_dir_and_parent_locked(ucpath, has_parent ? &parent : nullptr);

	try {

		auto it = m_map.find(ucpath);

		if (it == m_map.end()) {
			bRet = false;
		} else {
			remove_node(it);
		}

		// Also remove the deleted directory entry from its cached parent node
		// atomically under m_crit so a parent find_files() snapshot that stored
		// right before purge() cannot leave a stale child entry behind.
		if (erase_parent_file) {
			auto pit = m_map.find(parent);
			if (pit != m_map.end()) {
				pit->second->m_files.erase(file);
			}
		}
	} catch (...) {
		bRet = false;
	}

	return bRet;
}

struct CaseCacheScanContext {
	const wstring *ucfile;
	wstring matched_name;
	bool found;
};

// use our own callback so rest of the code doesn't need to know about Dokany internals
static int WINAPI casecache_fill_find_data(PWIN32_FIND_DATAW fdata, PWIN32_FIND_DATAW fdata_orig, void * dokan_cb, void * dokan_ctx)
{
	if (!dokan_ctx)
		return 0;

	CaseCacheScanContext *ctx = static_cast<CaseCacheScanContext *>(dokan_ctx);
	if (!ctx->ucfile || ctx->found)
		return 0;

	wstring ucname;
	if (touppercase(fdata->cFileName, ucname) && ucname == *ctx->ucfile) {
		ctx->matched_name = fdata->cFileName;
		ctx->found = true;
	}
	return 0;
}

int CaseCache::lookup_or_load_impl(LPCWSTR path, wstring& result_path, bool force_not_found, int& remaining_retries)
{
	int status = lookup(path, result_path, force_not_found);
	if (status != CASE_CACHE_MISS)
		return status;

	if (!m_con->IsCaseInsensitive())
		return CASE_CACHE_MISS;

	wstring dir;
	wstring file;
	if (!get_dir_and_file_from_path(path, &dir, &file))
		return CASE_CACHE_ERROR;

	wstring file_without_stream;
	wstring stream;
	get_file_stream(file.c_str(), &file_without_stream, &stream);

	wstring ucfile;
	if (!force_not_found && !touppercase(file_without_stream.c_str(), ucfile))
		return CASE_CACHE_ERROR;

	wstring last_case_dir;
	CaseCacheScanContext last_scan{ force_not_found ? nullptr : &ucfile, wstring(), false };
	bool have_scan = false;

	wstring case_dir;
	bool have_case_dir = false;

	for (;;) {
		// Re-resolve parent directory on retries so concurrent renames
		// (including case-only renames of an ancestor) do not pin a stale path.
		if (!have_case_dir) {
			int dir_status = lookup_or_load_impl(dir.c_str(), case_dir, false, remaining_retries);
			if (dir_status != CASE_CACHE_FOUND) {
				return CASE_CACHE_MISS;
			}
		}
		have_case_dir = false;

		wstring enc_dir;
		if (!encrypt_path(m_con, case_dir.c_str(), enc_dir)) {
			// If an ancestor was concurrently case-renamed between lookup and
			// encrypt_path (e.g., cold dir_iv lookup), retry if dir resolves differently.
			if (remaining_retries > 0) {
				wstring refreshed_dir;
				int refresh_budget = 0;
				if (lookup_or_load_impl(dir.c_str(), refreshed_dir, false, refresh_budget) == CASE_CACHE_FOUND &&
					refreshed_dir != case_dir) {
					--remaining_retries;
					case_dir = std::move(refreshed_dir);
					have_case_dir = true;
					continue;
				}
			}
			return CASE_CACHE_MISS;
		}

		CaseCacheScanContext scan_ctx{ force_not_found ? nullptr : &ucfile, wstring(), false };
		bool stored = false;
		DWORD find_err = find_files(m_con, case_dir.c_str(), enc_dir.c_str(),
			casecache_fill_find_data, NULL, &scan_ctx, &stored);
		if (find_err != 0) {
			// If the directory was concurrently case-renamed between lookup and
			// FindFirstFile, retry with the refreshed path if it actually changed.
			if ((find_err == ERROR_PATH_NOT_FOUND || find_err == ERROR_FILE_NOT_FOUND) &&
				remaining_retries > 0) {
				wstring refreshed_dir;
				int refresh_budget = 0;
				if (lookup_or_load_impl(dir.c_str(), refreshed_dir, false, refresh_budget) == CASE_CACHE_FOUND &&
					refreshed_dir != case_dir) {
					--remaining_retries;
					case_dir = std::move(refreshed_dir);
					have_case_dir = true;
					continue;
				}
			}
			return CASE_CACHE_MISS;
		}

		status = lookup(path, result_path, force_not_found);
		if (status == CASE_CACHE_FOUND || status == CASE_CACHE_NOT_FOUND) {
			return status;
		}
		if (status == CASE_CACHE_ERROR) {
			return status;
		}

		last_case_dir = std::move(case_dir);
		last_scan = std::move(scan_ctx);
		have_scan = true;

		// If store_if_unchanged() succeeded, our snapshot was un-invalidated;
		// missing on lookup() right after means LRU eviction or concurrent purge,
		// so resolve directly from this clean scan without burning retries.
		if (stored || remaining_retries <= 0) {
			break;
		}

		--remaining_retries;
	}

	// Note: if retries were exhausted under heavy concurrent namespace
	// churn, last_scan is a best-effort fallback rather than returning
	// CASE_CACHE_MISS. Under WinFsp's coarse operation guard, mutating
	// operations (create/rename/delete) execute under an exclusive
	// namespace lock and will not observe concurrent mutations here;
	// concurrent read/open lookups still rely on the subsequent backing
	// Win32 CreateFileW call as ground truth.
	if (have_scan) {
		bool isRoot = wcscmp(last_case_dir.c_str(), L"\\") == 0;
		if (!force_not_found && last_scan.found) {
			result_path = last_case_dir + (isRoot ? L"" : L"\\") + last_scan.matched_name + stream;
			return CASE_CACHE_FOUND;
		}
		result_path = last_case_dir + (isRoot ? L"" : L"\\") + file_without_stream + stream;
		return CASE_CACHE_NOT_FOUND;
	}

	return CASE_CACHE_MISS;
}

int CaseCache::lookup_or_load(LPCWSTR path, wstring& result_path, bool force_not_found)
{
	static constexpr int kMaxLoadDirRetries = 4; // 1 initial attempt + up to 4 retries across call tree
	int remaining_retries = kMaxLoadDirRetries;
	return lookup_or_load_impl(path, result_path, force_not_found, remaining_retries);
}

bool CaseCache::load_dir(LPCWSTR filepath)
{
	if (!m_con->IsCaseInsensitive())
		return true;

	wstring resolved;
	int status = lookup_or_load(filepath, resolved, false);
	return status == CASE_CACHE_FOUND || status == CASE_CACHE_NOT_FOUND;
}

// when a directory is renamed, do a search and replace in the cache

bool CaseCache::rename(LPCWSTR oldpath, LPCWSTR newpath)
{
	bool bRet = true;

	wstring ucold;

	if (!touppercase(oldpath, ucold))
		return false;

	wstring ucnew;

	if (!touppercase(newpath, ucnew))
		return false;

	strip_trailing_backslashes_inplace(ucold);
	strip_trailing_backslashes_inplace(ucnew);

	if (ucold.empty() || ucold == L"\\" || ucnew.empty() || ucnew == L"\\")
		return false;

	wstring newpath_norm = newpath;
	strip_trailing_backslashes_inplace(newpath_norm);

	wstring old_parent;
	bool has_old_parent = extract_normalized_parent(ucold, old_parent);
	wstring new_parent;
	bool has_new_parent = extract_normalized_parent(ucnew, new_parent);

	size_t oldlen = ucold.length();

	wstring newkey;

	list<wstring> toerase;

	list<pair<wstring, CaseCacheNode *>> toinsert;

	LockGuard guard(this);

	invalidate_subtree_and_parent_locked(ucold, has_old_parent ? &old_parent : nullptr);
	invalidate_subtree_and_parent_locked(ucnew, has_new_parent ? &new_parent : nullptr);

	try {

		for (const auto& it : m_map) {
			if (!is_same_or_descendant_path(it.first, ucold))
				continue;

			newkey = ucnew + it.first.substr(oldlen);

			it.second->m_path = newpath_norm + it.second->m_path.substr(oldlen);

			it.second->m_key = newkey;

			toerase.push_back(it.first);

			toinsert.push_back(make_pair(newkey, it.second));
		}

		for (const auto& key : toerase) {
			m_map.erase(key);
		}

		for (const auto& it : toinsert) {
			auto pr = m_map.insert(it);
			if (!pr.second) {
				// wasn't really inserted
				it.second->m_files.clear();
				m_spare_node_list.splice(m_spare_node_list.begin(), m_lru_list, it.second->m_list_it);
			}
		}

	} catch (...) {
		bRet = false;
	}

	return bRet;
}
