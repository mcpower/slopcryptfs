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

// CryptPropertyPage.cpp : implementation file
//

#include "stdafx.h"
#include "cppcryptfs.h"
#include "CryptPropertyPage.h"
#include "afxdialogex.h"


// CCryptPropertyPage dialog

IMPLEMENT_DYNAMIC(CCryptPropertyPage, CPropertyPage)

CCryptPropertyPage::CCryptPropertyPage()
	: CPropertyPage(IDD_CRYPTPROPERTYPAGE)
{
	m_psp.dwFlags &= ~PSP_HASHELP;
}

CCryptPropertyPage::CCryptPropertyPage(int id)
	: CPropertyPage(id)
{
	m_psp.dwFlags &= ~PSP_HASHELP;
}

CCryptPropertyPage::~CCryptPropertyPage()
{
}

void CCryptPropertyPage::DefaultAction()
{
}

void CCryptPropertyPage::ProcessCommandLine(LPCTSTR szCmd, BOOL bOnStartup, HANDLE hPipe)
{
}

void CCryptPropertyPage::DeviceChange()
{
}

void CCryptPropertyPage::OnExit()
{
	return;
}

void CCryptPropertyPage::HandleTooltipsActivation(MSG * pMsg, CWnd * This, CWnd * disabledCtrls[], int numOfCtrls, CToolTipCtrl * pTooltip)
{
	CRect  rect;
	POINT  pt;

	HWND   hWnd = pMsg->hwnd;
	LPARAM lParam = pMsg->lParam;

	//---------------------------------------------------------------------------
	//      Disabled control do not show tool tips, in modal dialog
	//
	//
	//      The hwnd of the WM_MOUSEMOVE above a disabled control
	//      is the hWnd of the Dialog itself, this confuse the tooltip
	//
	//      To correct this, if we get WM_MOUSEMOVE and the hwnd is the dialog's hwnd
	//
	//      We check on all the controls that are Visible, but disabled if the point is in their
	//  rectangle.
	//
	// In this case we alter the msg to the controls hWnd and coordinates before
	// Relaying it to the toolTip control
	//----------------------------------------


	if ((pMsg->message == WM_MOUSEMOVE) && (pMsg->hwnd == This->m_hWnd)) {

		//---------------------------
		// The point is in the dialog 
		// client coordinates
		//---------------------------
		pt.x = LOWORD(pMsg->lParam);  // horizontal position of cursor 
		pt.y = HIWORD(pMsg->lParam);  // vertical position of cursor 

		for (int i = 0; i < numOfCtrls; i++) {

			//---------------------------------
			// rect is the control rectangel in
			// Dialog client coordinates
			//----------------------------------
			disabledCtrls[i]->GetWindowRect(&rect);
			This->ScreenToClient(&rect);

			if (rect.PtInRect(pt)) {
				//----------------------------------------------------------------
				// The mouse is inside the control
				//
				// 1. We change the Msg hwnd    to the controls hWnd
				// 2. We change the Msg lParam  to the controls client coordinates
				//
				//----------------------------------------------------------------

				pMsg->hwnd = disabledCtrls[i]->m_hWnd;

				This->ClientToScreen(&pt);
				disabledCtrls[i]->ScreenToClient(&pt);
				pMsg->lParam = MAKELPARAM(pt.x, pt.y);
				break;
			}
		}
	}


	//---------------------------------------
	//      Relay the msg to the tool tip control
	//---------------------------------------
	pTooltip->RelayEvent(pMsg);

	//--------------------------------------
	//      Restore the original msg
	//--------------------------------------
	pMsg->hwnd = hWnd;
	pMsg->lParam = lParam;
}

void CCryptPropertyPage::DoDataExchange(CDataExchange* pDX)
{
	CPropertyPage::DoDataExchange(pDX);
}


BEGIN_MESSAGE_MAP(CCryptPropertyPage, CPropertyPage)
END_MESSAGE_MAP()


// CCryptPropertyPage message handlers
