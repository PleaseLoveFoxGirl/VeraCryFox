/*
 Copyright (c) 2013-2026 AM Crypto. All rights reserved.
 Governed by the Apache License 2.0 in the file License.txt.
*/
#include "System.h"
#include "Common/SecurityToken.h"
#include "Main/GraphicUserInterface.h"
#include "Platform/Directory.h"
#include "Volume/Hash.h"
#include "KeyVaultDialog.h"
#include "MountOptionsDialog.h"
#include "VolumeCreationWizard.h"

namespace VeraCryFox
{
	KeyVaultDialog::KeyVaultDialog (wxWindow *parent)
		: wxDialog (parent, wxID_ANY, L"Encrypted Key Vault", wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER)
	{
		wxBoxSizer *main = new wxBoxSizer (wxVERTICAL);
		wxStaticText *help = new wxStaticText (this, wxID_ANY,
			L"Keys are stored in /keys inside a standard encrypted volume. The volume must remain locked while not in use. Exporting or deleting a keyfile requires your confirmation.");
		help->Wrap (Gui->GetCharWidth (this) * 85);
		main->Add (help, 0, wxALL | wxEXPAND, 10);

		wxBoxSizer *pathRow = new wxBoxSizer (wxHORIZONTAL);
		pathRow->Add (new wxStaticText (this, wxID_ANY, L"Vault file:"), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
		PathText = new wxTextCtrl (this, wxID_ANY);
		pathRow->Add (PathText, 1, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
		OpenButton = new wxButton (this, wxID_ANY, L"Select / Unlock...");
		pathRow->Add (OpenButton, 0);
		main->Add (pathRow, 0, wxLEFT | wxRIGHT | wxBOTTOM | wxEXPAND, 10);

		EntryList = new wxListCtrl (this, wxID_ANY, wxDefaultPosition, wxSize (Gui->GetCharWidth (this) * 85, Gui->GetCharHeight (this) * 16), wxLC_REPORT | wxLC_SINGLE_SEL);
		EntryList->InsertColumn (0, L"Keyfile", wxLIST_FORMAT_LEFT, 280);
		EntryList->InsertColumn (1, L"Size", wxLIST_FORMAT_RIGHT, 100);
		EntryList->InsertColumn (2, L"SHA-256", wxLIST_FORMAT_LEFT, 420);
		EntryList->InsertColumn (3, wxEmptyString, wxLIST_FORMAT_LEFT, 0);
		main->Add (EntryList, 1, wxLEFT | wxRIGHT | wxEXPAND, 10);
		StatusText = new wxStaticText (this, wxID_ANY, L"Locked. No keyfile is loaded in this window.");
		main->Add (StatusText, 0, wxALL, 10);

		wxBoxSizer *buttons = new wxBoxSizer (wxHORIZONTAL);
		wxButton *createButton = new wxButton (this, wxID_ANY, L"Create vault...");
		ImportButton = new wxButton (this, wxID_ANY, L"Import...");
		ExportButton = new wxButton (this, wxID_ANY, L"Export...");
		DeleteButton = new wxButton (this, wxID_ANY, L"Remove...");
		wxButton *closeButton = new wxButton (this, wxID_CLOSE, L"Lock / Close");
		buttons->Add (createButton, 0, wxRIGHT, 6);
		buttons->Add (ImportButton, 0, wxRIGHT, 6);
		buttons->Add (ExportButton, 0, wxRIGHT, 6);
		buttons->Add (DeleteButton, 0, wxRIGHT, 6);
		buttons->Add (closeButton, 0, wxRIGHT, 6);
		createButton->Bind (wxEVT_BUTTON, &KeyVaultDialog::OnCreate, this);
		ImportButton->Bind (wxEVT_BUTTON, &KeyVaultDialog::OnImport, this);
		ExportButton->Bind (wxEVT_BUTTON, &KeyVaultDialog::OnExport, this);
		DeleteButton->Bind (wxEVT_BUTTON, &KeyVaultDialog::OnDelete, this);
		closeButton->Bind (wxEVT_BUTTON, &KeyVaultDialog::OnCloseClick, this);
		main->Add (buttons, 0, wxLEFT | wxRIGHT | wxBOTTOM, 10);
		SetSizerAndFit (main);
		SetMinSize (GetSize());
		Centre();
		OpenButton->Bind (wxEVT_BUTTON, &KeyVaultDialog::OnOpen, this);
		EntryList->Bind (wxEVT_LIST_ITEM_SELECTED, [this] (wxListEvent &) { UpdateButtons(); });
		EntryList->Bind (wxEVT_LIST_ITEM_DESELECTED, [this] (wxListEvent &) { UpdateButtons(); });
		Bind (wxEVT_CLOSE_WINDOW, &KeyVaultDialog::OnClose, this);
		UpdateButtons();
	}

	KeyVaultDialog::~KeyVaultDialog () { }

	DirectoryPath KeyVaultDialog::GetKeysDirectory () const
	{
		return DirectoryPath (wstring (MountedVault->MountPoint) + L"/keys");
	}

	void KeyVaultDialog::UpdateButtons ()
	{
		bool mounted = MountedVault.get() != nullptr;
		bool selected = mounted && EntryList->GetSelectedItemCount() == 1;
		ImportButton->Enable (mounted);
		ExportButton->Enable (selected);
		DeleteButton->Enable (selected);
		OpenButton->Enable (!mounted);
		PathText->Enable (!mounted);
	}

	void KeyVaultDialog::OnCreate (wxCommandEvent &)
	{
		if (MountedVault) return;
		VolumeCreationWizard *wizard = new VolumeCreationWizard (nullptr, true);
		CreatedPath = VolumePath();
		wizard->Bind (wxEVT_CLOSE_WINDOW, &KeyVaultDialog::OnWizardClosed, this);
		Hide();
		wizard->Show();
	}

	void KeyVaultDialog::OnWizardClosed (wxCloseEvent &event)
	{
		VolumeCreationWizard *wizard = dynamic_cast <VolumeCreationWizard *> (event.GetEventObject());
		if (wizard) CreatedPath = wizard->GetCreatedVolumePath();
		event.Skip();
		Show();
		Raise();
		if (!CreatedPath.IsEmpty())
		{
			PathText->SetValue (wstring (CreatedPath));
			OpenVault (CreatedPath);
		}
	}

	void KeyVaultDialog::OnOpen (wxCommandEvent &)
	{
		if (MountedVault) return;
		list < pair <wstring, wstring> > extensions;
		extensions.push_back (make_pair (L"vcfxvault", L"VeraCryFox key vault (*.vcfxvault)"));
		FilePathList paths = Gui->SelectFiles (this, L"Select encrypted key vault", false, false, extensions);
		if (!paths.empty()) OpenVault (*paths.front());
	}

	void KeyVaultDialog::OpenVault (const VolumePath &path)
	{
		try
		{
			if (path.IsEmpty()) return;
			PathText->SetValue (wstring (path));
			MountedVault = Core->GetMountedVolume (path);
			if (!MountedVault)
			{
				MountOptions options (Gui->GetPreferences().DefaultMountOptions);
				options.Path = make_shared <VolumePath> (path);
				MountOptionsDialog dialog (this, options, LangString["ENTER_VOL_PASSWORD"]);
				if (dialog.ShowModal() != wxID_OK) return;
				MountedVault = Gui->MountVolume (options);
			}
			if (!MountedVault) return;
			if (!GetKeysDirectory().IsDirectory()) Directory::Create (GetKeysDirectory());
			RefreshEntries();
		}
		catch (exception &e)
		{
			Gui->ShowError (e);
			if (MountedVault)
			{
				try { Gui->DismountVolume (MountedVault); } catch (...) { }
				MountedVault.reset();
			}
			EntryList->DeleteAllItems();
			StatusText->SetLabel (L"Locked. No keyfile is loaded in this window.");
			UpdateButtons();
		}
	}

	FilePath KeyVaultDialog::GetSelectedEntry () const
	{
		long selected = EntryList->GetNextItem (-1, wxLIST_NEXT_ALL, wxLIST_STATE_SELECTED);
		if (selected < 0) return FilePath();
		return FilePath (EntryList->GetItemText (selected, 3).wc_str());
	}

	void KeyVaultDialog::RefreshEntries ()
	{
		EntryList->DeleteAllItems();
		if (!MountedVault) { UpdateButtons(); return; }
		foreach (shared_ptr <FilePath> path, Directory::GetFilePaths (GetKeysDirectory()))
		{
			File file;
			file.Open (*path);
			if (file.Length() == 0 || file.Length() > 64 * BYTES_PER_MB) continue;
			Sha256 hash;
			hash.Init();
			Buffer buffer (1024 * 1024);
			uint64 remaining = file.Length();
			while (remaining)
			{
				size_t length = (size_t) std::min (remaining, (uint64) buffer.Size());
				if (file.Read (buffer.GetRange (0, length)) != length) throw MissingVolumeData (SRC_POS);
				hash.ProcessData (buffer.GetRange (0, length));
				remaining -= length;
			}
			Buffer digest (32);
			hash.GetDigest (digest);
			wxString hex;
			for (size_t index = 0; index < digest.Size(); ++index) hex += wxString::Format (L"%02x", digest[index]);
			long index = EntryList->InsertItem (EntryList->GetItemCount(), wxString (wstring (path->ToBaseName())));
			EntryList->SetItem (index, 1, Gui->SizeToString (file.Length()));
			EntryList->SetItem (index, 2, hex);
			EntryList->SetItem (index, 3, wstring (*path));
		}
		StatusText->SetLabel (wxString::Format (L"Unlocked: %s — %lld keyfile(s).", wstring (MountedVault->MountPoint).c_str(), (long long) EntryList->GetItemCount()));
		UpdateButtons();
	}

	void KeyVaultDialog::OnImport (wxCommandEvent &)
	{
		if (!MountedVault) return;
		try
		{
			FilePathList files = Gui->SelectFiles (this, L"Import keyfiles into encrypted vault", false, true);
			foreach (shared_ptr <FilePath> source, files)
			{
				File file;
				file.Open (*source);
				if (file.Length() == 0 || file.Length() > 64 * BYTES_PER_MB)
				{
					Gui->ShowWarning (wxString::Format (L"Keyfile skipped (empty or larger than 64 MiB): %s", wxString (wstring (*source)).c_str()));
					continue;
				}
				FilePath destination (wstring (GetKeysDirectory()) + L"/" + wstring (source->ToBaseName()));
				if (destination.IsFile() && !Gui->AskYesNo (L"Replace the existing keyfile with the same name?", false, true)) continue;
				File::Copy (*source, destination, false);
			}
			RefreshEntries();
		}
		catch (exception &e) { Gui->ShowError (e); }
	}

	void KeyVaultDialog::OnExport (wxCommandEvent &)
	{
		FilePath source = GetSelectedEntry();
		if (source.IsEmpty()) return;
		try
		{
			DirectoryPath directory = Gui->SelectDirectory (this, L"Export keyfile to an unencrypted directory");
			if (directory.IsEmpty()) return;
			FilePath destination (wstring (directory) + L"/" + wstring (source.ToBaseName()));
			if (destination.IsFile() && !Gui->AskYesNo (L"Overwrite the existing unexported file?", false, true)) return;
			File::Copy (source, destination, false);
		}
		catch (exception &e) { Gui->ShowError (e); }
	}

	void KeyVaultDialog::OnDelete (wxCommandEvent &)
	{
		FilePath source = GetSelectedEntry();
		if (source.IsEmpty()) return;
		if (!Gui->AskYesNo (L"Remove the selected keyfile from the vault? This is a filesystem deletion, not a guaranteed physical-media wipe.", false, true)) return;
		try { source.Delete(); RefreshEntries(); }
		catch (exception &e) { Gui->ShowError (e); }
	}

	void KeyVaultDialog::OnCloseClick (wxCommandEvent &) { Close(); }

	void KeyVaultDialog::OnClose (wxCloseEvent &event)
	{
		if (MountedVault)
		{
			try { Gui->DismountVolume (MountedVault); MountedVault.reset(); }
			catch (exception &e) { Gui->ShowError (e); if (event.CanVeto()) event.Veto(); return; }
		}
		event.Skip();
	}
}
