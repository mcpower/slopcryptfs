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
#include "StillInUseDialog.h"
#include "cryptdefaults.h"
#include "locutils.h"
#include "resource.h"

#include <algorithm>
#include <cstddef>
#include <cstring>

namespace {

constexpr UINT kIdIcon = 2001;
constexpr UINT kIdMessage = 2002;
constexpr UINT kIdList = 2003;
constexpr UINT kIdRefresh = 2004;
constexpr UINT kIdCopy = 2005;

constexpr int kColApp = 0;
constexpr int kColPid = 1;
constexpr int kColPath = 2;

} // namespace

BEGIN_MESSAGE_MAP(CStillInUseDialog, CDialog)
  ON_WM_SIZE()
  ON_WM_GETMINMAXINFO()
  ON_BN_CLICKED(IDYES, &CStillInUseDialog::OnBnClickedYes)
  ON_BN_CLICKED(IDNO, &CStillInUseDialog::OnBnClickedNo)
  ON_BN_CLICKED(kIdRefresh, &CStillInUseDialog::OnBnClickedRefresh)
  ON_BN_CLICKED(kIdCopy, &CStillInUseDialog::OnBnClickedCopy)
END_MESSAGE_MAP()

CStillInUseDialog::CStillInUseDialog(const wchar_t *mountpoint,
                                     OpenHandlesReport report, CWnd *pParent)
    : m_hasMountpoint(mountpoint != nullptr && mountpoint[0] != L'\0'),
      m_report(std::move(report)) {
  if (m_hasMountpoint) {
    m_mountpoint = mountpoint;
  }

  static_assert(alignof(ModalDialogTemplate) >= alignof(DWORD),
                "DLGTEMPLATE must be DWORD-aligned");
  static_assert(offsetof(ModalDialogTemplate, menu) == sizeof(DLGTEMPLATE),
                "DLGTEMPLATE trailing WORD fields must be contiguous");

  m_dlgTemplate.tmpl.style = WS_POPUP | WS_CAPTION | WS_SYSMENU |
                             WS_THICKFRAME | WS_CLIPCHILDREN | DS_MODALFRAME;
  m_dlgTemplate.tmpl.dwExtendedStyle = 0;
  m_dlgTemplate.tmpl.cdit = 0;
  m_dlgTemplate.tmpl.x = 0;
  m_dlgTemplate.tmpl.y = 0;
  m_dlgTemplate.tmpl.cx = 320;
  m_dlgTemplate.tmpl.cy = 200;
  m_dlgTemplate.menu = 0;
  m_dlgTemplate.wndClass = 0;
  m_dlgTemplate.title = 0;

  InitModalIndirect(&m_dlgTemplate.tmpl, pParent);
}

int CStillInUseDialog::Scale(int px) const noexcept {
  return MulDiv(px, m_dpi, 96);
}

BOOL CStillInUseDialog::OnInitDialog() {
  CDialog::OnInitDialog();

  CDC *dc = GetDC();
  if (dc) {
    m_dpi = dc->GetDeviceCaps(LOGPIXELSX);
    if (m_dpi <= 0) {
      m_dpi = 96;
    }
    ReleaseDC(dc);
  }

  NONCLIENTMETRICSW ncm = {};
  ncm.cbSize = sizeof(ncm);
  if (SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0)) {
    m_font.CreateFontIndirectW(&ncm.lfMessageFont);
  } else {
    m_font.CreateStockObject(DEFAULT_GUI_FONT);
  }

  SetWindowTextW(AppDisplayName);
  SetWindowPos(nullptr, 0, 0, Scale(640), Scale(380),
               SWP_NOMOVE | SWP_NOZORDER);

  CRect dummy(0, 0, 10, 10);

  m_icon.Create(nullptr, WS_CHILD | WS_VISIBLE | SS_ICON | SS_REALSIZEIMAGE,
                dummy, this, kIdIcon);
  m_icon.SetIcon(::LoadIconW(nullptr, IDI_ERROR));

  m_message.Create(L"",
                   WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX |
                       SS_EDITCONTROL,
                   dummy, this, kIdMessage);
  m_message.SetFont(&m_font);

  m_list.Create(WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | LVS_REPORT |
                    LVS_SHOWSELALWAYS,
                dummy, this, kIdList);
  m_list.SetExtendedStyle(LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES |
                          LVS_EX_DOUBLEBUFFER);
  m_list.SetFont(&m_font);
  m_list.InsertColumn(kColApp, L"Application", LVCFMT_LEFT, Scale(165));
  m_list.InsertColumn(kColPid, L"PID", LVCFMT_RIGHT, Scale(65));
  m_list.InsertColumn(kColPath, L"Path", LVCFMT_LEFT, Scale(350));

  m_btnRefresh.Create(L"&Refresh",
                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, dummy,
                      this, kIdRefresh);
  m_btnRefresh.SetFont(&m_font);

  m_btnCopy.Create(L"&Copy",
                   WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, dummy,
                   this, kIdCopy);
  m_btnCopy.SetFont(&m_font);

  m_btnYes.Create(L"&Yes",
                  WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON, dummy,
                  this, IDYES);
  m_btnYes.SetFont(&m_font);

  m_btnNo.Create(L"&No",
                 WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, dummy,
                 this, IDNO);
  m_btnNo.SetFont(&m_font);

  UpdateHeaderText();
  PopulateList();
  LayoutControls();
  CenterWindow(GetParent());

  SetDefID(IDNO);
  m_btnNo.SetFocus();
  return FALSE;
}

void CStillInUseDialog::UpdateHeaderText() {
  if (m_noLongerMounted) {
    CString msg;
    if (m_hasMountpoint) {
      msg.Format(L"%s is no longer mounted.", m_mountpoint.c_str());
    } else {
      msg = L"Filesystem(s) are no longer mounted.";
    }
    m_message.SetWindowTextW(msg);
    m_icon.SetIcon(::LoadIconW(nullptr, IDI_INFORMATION));
    return;
  }

  if (m_report.open_handle_count <= 0 && m_report.entries.empty()) {
    CString msg;
    if (m_hasMountpoint) {
      msg.Format(L"%s is no longer in use. Do you wish to continue dismounting?",
                 m_mountpoint.c_str());
    } else {
      msg = L"Filesystem(s) are no longer in use. Do you wish to continue "
            L"dismounting?";
    }
    m_message.SetWindowTextW(msg);
    m_icon.SetIcon(::LoadIconW(nullptr, IDI_INFORMATION));
    return;
  }

  m_icon.SetIcon(::LoadIconW(nullptr, IDI_ERROR));
  CString strMsg;
  if (m_hasMountpoint) {
    strMsg.Format(LocUtils::GetStringFromResources(IDS_IS_STILL_IN_USE).c_str(),
                  m_mountpoint.c_str());
  } else {
    strMsg = LocUtils::GetStringFromResources(IDS_FS_IS_STILL_IN_USE).c_str();
  }
  if (m_report.truncated) {
    strMsg +=
        L"\r\n(Handle scan incomplete; some processes may not be listed.)";
  }
  m_message.SetWindowTextW(strMsg);
}

void CStillInUseDialog::PopulateList() {
  m_list.SetRedraw(FALSE);
  m_list.DeleteAllItems();

  if (m_report.entries.empty()) {
    if (m_report.open_handle_count > 0) {
      int idx = m_list.InsertItem(0, L"(Unknown)");
      m_list.SetItemText(idx, kColPid, L"-");
      CString countText;
      countText.Format(L"(%d open handle(s) detected)",
                       m_report.open_handle_count);
      m_list.SetItemText(idx, kColPath, countText);
    }
  } else {
    for (int i = 0; i < static_cast<int>(m_report.entries.size()); ++i) {
      const auto &e = m_report.entries[i];
      std::wstring appName =
          !e.process_name.empty() ? e.process_name : L"(System / Unknown)";
      std::wstring pidText =
          (e.pid != 0) ? std::to_wstring(e.pid) : std::wstring(L"-");

      int idx = m_list.InsertItem(i, appName.c_str());
      m_list.SetItemText(idx, kColPid, pidText.c_str());
      m_list.SetItemText(idx, kColPath, e.display_path.c_str());
    }
  }

  m_list.SetColumnWidth(kColPath, LVSCW_AUTOSIZE_USEHEADER);
  m_minPathColWidth = m_list.GetColumnWidth(kColPath);

  m_btnCopy.EnableWindow(m_list.GetItemCount() > 0 ? TRUE : FALSE);
  m_list.SetRedraw(TRUE);
  m_list.Invalidate();
}

void CStillInUseDialog::LayoutControls() {
  if (!::IsWindow(m_list.GetSafeHwnd())) {
    return;
  }

  CRect rc;
  GetClientRect(&rc);

  const int margin = Scale(12);
  const int gap = Scale(8);
  const int iconSize = Scale(32);
  const int btnW = Scale(84);
  const int btnH = Scale(26);
  const int msgLeft = margin + iconSize + gap;
  const int msgWidth = (std::max)(Scale(100), rc.Width() - margin - msgLeft);

  int msgTextH = iconSize;
  CString msgText;
  m_message.GetWindowTextW(msgText);
  if (CDC *dc = m_message.GetDC()) {
    CFont *oldFont = dc->SelectObject(&m_font);
    CRect textRc(0, 0, msgWidth, 0);
    dc->DrawTextW(msgText, &textRc,
                  DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_EDITCONTROL);
    if (oldFont) {
      dc->SelectObject(oldFont);
    }
    m_message.ReleaseDC(dc);
    if (textRc.Height() > 0) {
      msgTextH = textRc.Height();
    }
  }

  const int headerBlockH = (std::max)(iconSize, msgTextH);
  const int msgTop = margin + (headerBlockH - msgTextH) / 2;

  m_icon.MoveWindow(margin, margin, iconSize, iconSize);
  m_message.MoveWindow(msgLeft, msgTop, msgWidth, msgTextH);
  m_message.Invalidate();

  const int listTop = margin + headerBlockH + gap;
  const int btnTop = rc.Height() - margin - btnH;
  const int listH = (std::max)(Scale(60), btnTop - gap - listTop);
  const int listW = (std::max)(Scale(120), rc.Width() - margin * 2);

  m_list.MoveWindow(margin, listTop, listW, listH);

  // Expand the Path column to fill the exact inner client width of the list.
  CRect listClient;
  m_list.GetClientRect(&listClient);
  const int appW = m_list.GetColumnWidth(kColApp);
  const int pidW = m_list.GetColumnWidth(kColPid);
  const int pathW = (std::max)(
      (std::max)(Scale(140), m_minPathColWidth),
      listClient.Width() - appW - pidW);
  m_list.SetColumnWidth(kColPath, pathW);

  m_btnRefresh.MoveWindow(margin, btnTop, btnW, btnH);
  m_btnCopy.MoveWindow(margin + btnW + gap, btnTop, btnW, btnH);

  const int noLeft = rc.Width() - margin - btnW;
  const int yesLeft = noLeft - gap - btnW;
  m_btnYes.MoveWindow(yesLeft, btnTop, btnW, btnH);
  m_btnNo.MoveWindow(noLeft, btnTop, btnW, btnH);
}

void CStillInUseDialog::CopyListToClipboard() {
  const int itemCount = m_list.GetItemCount();
  if (itemCount <= 0) {
    return;
  }

  const bool onlySelected = (m_list.GetSelectedCount() > 0);
  std::wstring text;
  for (int i = 0; i < itemCount; ++i) {
    if (onlySelected &&
        m_list.GetItemState(i, LVIS_SELECTED) != LVIS_SELECTED) {
      continue;
    }
    if (!text.empty()) {
      text += L"\r\n";
    }
    text += static_cast<LPCWSTR>(m_list.GetItemText(i, kColApp));
    text += L"\t";
    text += static_cast<LPCWSTR>(m_list.GetItemText(i, kColPid));
    text += L"\t";
    text += static_cast<LPCWSTR>(m_list.GetItemText(i, kColPath));
  }

  if (text.empty() || !OpenClipboard()) {
    return;
  }
  EmptyClipboard();
  const size_t bytes = (text.size() + 1) * sizeof(wchar_t);
  HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
  if (hMem) {
    void *dst = GlobalLock(hMem);
    if (dst) {
      memcpy(dst, text.c_str(), bytes);
      GlobalUnlock(hMem);
      if (!SetClipboardData(CF_UNICODETEXT, hMem)) {
        GlobalFree(hMem);
      }
    } else {
      GlobalFree(hMem);
    }
  }
  CloseClipboard();
}

BOOL CStillInUseDialog::PreTranslateMessage(MSG *pMsg) {
  if (pMsg->message == WM_KEYDOWN && pMsg->wParam == 'C' &&
      (GetKeyState(VK_CONTROL) & 0x8000) != 0 &&
      (GetKeyState(VK_MENU) & 0x8000) == 0) {
    CopyListToClipboard();
    return TRUE;
  }
  return CDialog::PreTranslateMessage(pMsg);
}

void CStillInUseDialog::OnSize(UINT nType, int cx, int cy) {
  CDialog::OnSize(nType, cx, cy);
  LayoutControls();
}

void CStillInUseDialog::OnGetMinMaxInfo(MINMAXINFO *lpMMI) {
  CDialog::OnGetMinMaxInfo(lpMMI);
  if (lpMMI) {
    lpMMI->ptMinTrackSize.x = Scale(460);
    lpMMI->ptMinTrackSize.y = Scale(260);
  }
}

void CStillInUseDialog::OnOK() {
  const DWORD defId = GetDefID();
  const int result =
      (HIWORD(defId) == DC_HASDEFID && LOWORD(defId) == IDYES) ? IDYES : IDNO;
  EndDialog(result);
}

void CStillInUseDialog::OnCancel() { EndDialog(IDNO); }

void CStillInUseDialog::OnBnClickedYes() { EndDialog(IDYES); }

void CStillInUseDialog::OnBnClickedNo() { EndDialog(IDNO); }

void CStillInUseDialog::OnBnClickedRefresh() {
  CWaitCursor wait;
  OpenHandlesReport refreshed;
  const wchar_t *mp = m_hasMountpoint ? m_mountpoint.c_str() : nullptr;

  // Clear any default-button border placed on Refresh when it was clicked.
  m_btnRefresh.SetButtonStyle(BS_PUSHBUTTON, TRUE);

  if (!GetOpenHandleReport(mp, refreshed)) {
    m_noLongerMounted = true;
    m_report = OpenHandlesReport{};
    UpdateHeaderText();
    PopulateList();
    LayoutControls();
    m_btnYes.EnableWindow(FALSE);
    m_btnRefresh.EnableWindow(FALSE);
    m_btnNo.SetWindowTextW(L"&Close");
    m_btnYes.SetButtonStyle(BS_PUSHBUTTON, TRUE);
    m_btnNo.SetButtonStyle(BS_DEFPUSHBUTTON, TRUE);
    SetDefID(IDNO);
    GotoDlgCtrl(&m_btnNo);
    return;
  }

  m_noLongerMounted = false;
  m_report = std::move(refreshed);
  UpdateHeaderText();
  PopulateList();
  LayoutControls();

  if (m_report.open_handle_count <= 0 && m_report.entries.empty()) {
    m_btnNo.SetButtonStyle(BS_PUSHBUTTON, TRUE);
    m_btnYes.SetButtonStyle(BS_DEFPUSHBUTTON, TRUE);
    SetDefID(IDYES);
    GotoDlgCtrl(&m_btnYes);
  } else {
    m_btnYes.SetButtonStyle(BS_PUSHBUTTON, TRUE);
    m_btnNo.SetButtonStyle(BS_DEFPUSHBUTTON, TRUE);
    SetDefID(IDNO);
    GotoDlgCtrl(&m_btnNo);
  }
}

void CStillInUseDialog::OnBnClickedCopy() { CopyListToClipboard(); }
