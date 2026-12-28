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

#include <string>

#include "dokan/OpenHandleInfo.h"

class CStillInUseDialog : public CDialog {
public:
  CStillInUseDialog(const wchar_t *mountpoint, OpenHandlesReport report,
                    CWnd *pParent = nullptr);
  ~CStillInUseDialog() override = default;

  BOOL PreTranslateMessage(MSG *pMsg) override;

protected:
  BOOL OnInitDialog() override;
  void OnOK() override;
  void OnCancel() override;

  afx_msg void OnSize(UINT nType, int cx, int cy);
  afx_msg void OnGetMinMaxInfo(MINMAXINFO *lpMMI);
  afx_msg void OnBnClickedYes();
  afx_msg void OnBnClickedNo();
  afx_msg void OnBnClickedRefresh();
  afx_msg void OnBnClickedCopy();

  DECLARE_MESSAGE_MAP()

private:
  struct alignas(DWORD) ModalDialogTemplate {
    DLGTEMPLATE tmpl;
    WORD menu;
    WORD wndClass;
    WORD title;
  };

  int Scale(int px) const noexcept;
  void PopulateList();
  void UpdateHeaderText();
  void LayoutControls();
  void CopyListToClipboard();

  ModalDialogTemplate m_dlgTemplate{};
  std::wstring m_mountpoint;
  bool m_hasMountpoint = false;
  bool m_noLongerMounted = false;
  OpenHandlesReport m_report;
  int m_dpi = 96;
  int m_minPathColWidth = 0;

  CFont m_font;
  CStatic m_icon;
  CStatic m_message;
  CListCtrl m_list;
  CButton m_btnRefresh;
  CButton m_btnCopy;
  CButton m_btnYes;
  CButton m_btnNo;
};
