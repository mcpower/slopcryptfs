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
#include "context/cryptcontext.h"
#include "cryptdokanpriv.h"

struct CryptMountOptions;

class CryptThreadData {
public:
	FSP_FILE_SYSTEM *FileSystem;
	CryptContext con;
	wstring mountpoint;
	wstring recreateMountDirPath;
	vector<BYTE> recreateMountDirDaclSd;
	FILETIME recreateMountDirTimes[3];
	DWORD recreateMountDirAttrs;
	HANDLE stopDoneEvent;
	bool dispatcherStarted;
	bool stopInProgress;
	bool recreateMountDirOnUnmount;
	bool haveRecreateMountDirTimes;

	// disallow copying
	CryptThreadData(CryptThreadData const&) = delete;
	void operator=(CryptThreadData const&) = delete;
	CryptThreadData()
		: FileSystem(nullptr),
		  recreateMountDirTimes{},
		  recreateMountDirAttrs(INVALID_FILE_ATTRIBUTES),
		  stopDoneEvent(nullptr),
		  dispatcherStarted(false),
		  stopInProgress(false),
		  recreateMountDirOnUnmount(false),
		  haveRecreateMountDirTimes(false) {}

	void StopDispatcherOnce();
	bool BeginStopDispatcherAsync();
private:
	friend class MountPointManager; // only MountPointManager can delete
	friend int mount_crypt_fs(const WCHAR* mountpoint, const WCHAR *path,
		const WCHAR *config_path, const WCHAR *password,
		wstring &mes, bool reverse, bool readonly, const CryptMountOptions& opts);
	virtual ~CryptThreadData();
};
