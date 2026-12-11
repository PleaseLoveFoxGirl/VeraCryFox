/*
 Copyright (c) 2013-2026 AM Crypto. All rights reserved.
 Governed by the Apache License 2.0 in the file License.txt.
*/
#ifndef TC_HEADER_Main_Forms_KeyVaultDialog
#define TC_HEADER_Main_Forms_KeyVaultDialog

#include "Forms.h"
#include "Main/Main.h"

namespace VeraCryFox
{
	// A vault is a normal, interoperable encrypted volume, not a new crypto format.
	// The "keys" directory contains ordinary keyfiles protected by that volume.
	class KeyVaultDialog : public wxDialog
	{
	public:
		KeyVaultDialog (wxWindow *parent);
		virtual ~KeyVaultDialog ();

	protected:
		void OnCreate (wxCommandEvent &event);
		void OnOpen (wxCommandEvent &event);
		void OnImport (wxCommandEvent &event);
		void OnExport (wxCommandEvent &event);
		void OnDelete (wxCommandEvent &event);
		void OnCloseClick (wxCommandEvent &event);
		void OnClose (wxCloseEvent &event);
		void OnWizardClosed (wxCloseEvent &event);
		void OpenVault (const VolumePath &path);
		void RefreshEntries ();
		void UpdateButtons ();
		DirectoryPath GetKeysDirectory () const;
		FilePath GetSelectedEntry () const;

		wxTextCtrl *PathText;
		wxListCtrl *EntryList;
		wxButton *OpenButton;
		wxButton *ImportButton;
		wxButton *ExportButton;
		wxButton *DeleteButton;
		wxStaticText *StatusText;
		shared_ptr <VolumeInfo> MountedVault;
		VolumePath CreatedPath;
	};
}
#endif
