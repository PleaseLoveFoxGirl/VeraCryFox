/*
 Copyright (c) 2013-2026 AM Crypto. All rights reserved.
 Governed by the Apache License 2.0 in the file License.txt.
*/
#include "System.h"
#include "Main/GraphicUserInterface.h"
#include "DeviceSelectionDialog.h"
#include "WipeDialog.h"

namespace VeraCryFox
{
	WipeDialog::Worker::Worker (WipeDialog *dialog, const FilePath &target, const vector <WipeAlgorithmId> &plan,
		bool verify, bool truncate, bool deleteFile, const wstring &confirmation)
		: wxThread (wxTHREAD_JOINABLE), Dialog (dialog), Target (target), Plan (plan),
		Verify (verify), Truncate (truncate), DeleteFile (deleteFile), Confirmation (confirmation) { }

	wxThread::ExitCode WipeDialog::Worker::Entry ()
	{
		bool cancelled = false;
		try { Dialog->OperationResult->Report = VcfWipe::Execute (Target, Plan, Verify, Truncate, DeleteFile, Confirmation, &Dialog->Progress); }
		catch (VcfWipeCancelled &) { cancelled = true; }
		catch (std::exception &e)
		{
			ScopeLock lock (Dialog->OperationResult->AccessMutex);
			Dialog->OperationResult->Error = e.what();
		}
		catch (...)
		{
			ScopeLock lock (Dialog->OperationResult->AccessMutex);
			Dialog->OperationResult->Error = "Unknown error while wiping the target.";
		}
		{
			ScopeLock lock (Dialog->OperationResult->AccessMutex);
			Dialog->OperationResult->Succeeded = Dialog->OperationResult->Error.empty() && !cancelled;
			Dialog->OperationResult->Cancelled = cancelled;
		}
		wxQueueEvent (Dialog, new wxThreadEvent());
		return 0;
	}

	WipeDialog::WipeDialog (wxWindow *parent)
		: wxDialog (parent, wxID_ANY, L"Secure Data Wiping", wxDefaultPosition, wxDefaultSize, wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER),
		ProgressTimer (this), OperationThread (nullptr), Running (false), DeviceTarget (false)
	{
		wxBoxSizer *main = new wxBoxSizer (wxVERTICAL);
		wxStaticText *warning = new wxStaticText (this, wxID_ANY,
			L"WARNING: Wiping irreversibly overwrites data. Unmount every target volume first. Overwriting does not guarantee physical erasure on flash, journaled, copy-on-write, network, virtual or snapshotted storage.");
		warning->Wrap (Gui->GetCharWidth (this) * 95);
		main->Add (warning, 0, wxALL | wxEXPAND, 10);

		wxBoxSizer *targetRow = new wxBoxSizer (wxHORIZONTAL);
		targetRow->Add (new wxStaticText (this, wxID_ANY, L"File or raw device:"), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
		TargetText = new wxTextCtrl (this, wxID_ANY, wxEmptyString, wxDefaultPosition, wxDefaultSize, wxTE_READONLY);
		targetRow->Add (TargetText, 1, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
		SelectFileButton = new wxButton (this, wxID_ANY, L"Select &file...");
		SelectDeviceButton = new wxButton (this, wxID_ANY, L"Select &device...");
		targetRow->Add (SelectFileButton, 0, wxRIGHT, 6);
		targetRow->Add (SelectDeviceButton, 0);
		main->Add (targetRow, 0, wxLEFT | wxRIGHT | wxBOTTOM | wxEXPAND, 10);

		wxStaticText *confirmationLabel = new wxStaticText (this, wxID_ANY, L"For a raw device, type its exact full path to confirm:");
		main->Add (confirmationLabel, 0, wxLEFT | wxRIGHT | wxBOTTOM, 10);
		ConfirmationText = new wxTextCtrl (this, wxID_ANY);
		ConfirmationText->Enable (false);
		main->Add (ConfirmationText, 0, wxLEFT | wxRIGHT | wxBOTTOM | wxEXPAND, 10);

		wxBoxSizer *algorithmRow = new wxBoxSizer (wxHORIZONTAL);
		wxString names[] = { L"Zero (1 pass)", L"0xFF (1 pass)", L"0xAA (1 pass)", L"0x55 (1 pass)",
			L"OS cryptographic random (1 pass)", L"DoD 5220.22-M (3 passes)", L"DoD 5220.22-M (7 passes)",
			L"Schneier (7 passes)", L"Gutmann (35 passes)", L"Random (256 passes)" };
		AlgorithmList = new wxCheckListBox (this, wxID_ANY, wxDefaultPosition, wxSize (Gui->GetCharWidth (this) * 55, Gui->GetCharHeight (this) * 12), 10, names);
		algorithmRow->Add (AlgorithmList, 1, wxRIGHT | wxEXPAND, 6);
		wxBoxSizer *moveButtons = new wxBoxSizer (wxVERTICAL);
		UpButton = new wxButton (this, wxID_ANY, L"Move &up");
		DownButton = new wxButton (this, wxID_ANY, L"Move &down");
		moveButtons->Add (UpButton, 0, wxBOTTOM, 6);
		moveButtons->Add (DownButton, 0);
		algorithmRow->Add (moveButtons, 0, wxALIGN_TOP);
		main->Add (algorithmRow, 1, wxLEFT | wxRIGHT | wxBOTTOM | wxEXPAND, 10);
		Algorithms.push_back (TC_WIPE_ZERO);
		Algorithms.push_back (TC_WIPE_FF);
		Algorithms.push_back (TC_WIPE_AA);
		Algorithms.push_back (TC_WIPE_55);
		Algorithms.push_back (TC_WIPE_1_RAND);
		Algorithms.push_back (TC_WIPE_3_DOD_5220);
		Algorithms.push_back (TC_WIPE_7_DOD_5220);
		Algorithms.push_back (TC_WIPE_7_SCHNEIER);
		Algorithms.push_back (TC_WIPE_35_GUTMANN);
		Algorithms.push_back (TC_WIPE_256);
		AlgorithmList->Check (4);

		wxBoxSizer *options = new wxBoxSizer (wxHORIZONTAL);
		AllPassesCheck = new wxCheckBox (this, wxID_ANY, L"Complete selected algorithm sequence(s)");
		AllPassesCheck->SetValue (true);
		PassLabel = new wxStaticText (this, wxID_ANY, L"Total passes:");
		PassCount = new wxSpinCtrl (this, wxID_ANY, L"1", wxDefaultPosition, wxDefaultSize, wxSP_ARROW_KEYS, 1, 1024, 1);
		PassCount->Enable (false);
		options->Add (AllPassesCheck, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 8);
		options->Add (PassLabel, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
		options->Add (PassCount, 0, wxALIGN_CENTER_VERTICAL);
		main->Add (options, 0, wxLEFT | wxRIGHT | wxBOTTOM, 10);
		VerifyCheck = new wxCheckBox (this, wxID_ANY, L"Read back and verify every pass (SHA-256)");
		VerifyCheck->SetValue (true);
		TruncateCheck = new wxCheckBox (this, wxID_ANY, L"Truncate file after wiping");
		DeleteCheck = new wxCheckBox (this, wxID_ANY, L"Delete file after wiping");
		main->Add (VerifyCheck, 0, wxLEFT | wxRIGHT | wxBOTTOM, 10);
		main->Add (TruncateCheck, 0, wxLEFT | wxRIGHT | wxBOTTOM, 10);
		main->Add (DeleteCheck, 0, wxLEFT | wxRIGHT | wxBOTTOM, 10);

		OperationResult = make_shared <Result>();
		OperationResult->Report.PassCount = 1;
		ProgressGauge = new wxGauge (this, wxID_ANY, 10000);
		main->Add (ProgressGauge, 0, wxLEFT | wxRIGHT | wxEXPAND, 10);
		StatusText = new wxStaticText (this, wxID_ANY, L"Select a target and at least one algorithm.");
		StatusText->Wrap (Gui->GetCharWidth (this) * 95);
		main->Add (StatusText, 0, wxALL | wxEXPAND, 10);
		wxBoxSizer *buttons = new wxBoxSizer (wxHORIZONTAL);
		StartButton = new wxButton (this, wxID_ANY, L"Start &wipe");
		CancelButton = new wxButton (this, wxID_ANY, L"&Cancel wipe");
		CloseButton = new wxButton (this, wxID_CLOSE, L"&Close");
		CancelButton->Enable (false);
		buttons->Add (StartButton, 0, wxRIGHT, 6);
		buttons->Add (CancelButton, 0, wxRIGHT, 6);
		buttons->Add (CloseButton, 0);
		main->Add (buttons, 0, wxLEFT | wxRIGHT | wxBOTTOM, 10);
		SetSizerAndFit (main);
		SetMinSize (GetSize());
		Centre();

		SelectFileButton->Bind (wxEVT_BUTTON, &WipeDialog::OnSelectFile, this);
		SelectDeviceButton->Bind (wxEVT_BUTTON, &WipeDialog::OnSelectDevice, this);
		StartButton->Bind (wxEVT_BUTTON, &WipeDialog::OnStart, this);
		CancelButton->Bind (wxEVT_BUTTON, &WipeDialog::OnCancel, this);
		CloseButton->Bind (wxEVT_BUTTON, &WipeDialog::OnCloseClick, this);
		DeleteCheck->Bind (wxEVT_CHECKBOX, &WipeDialog::OnDeleteChanged, this);
		UpButton->Bind (wxEVT_BUTTON, &WipeDialog::OnMoveAlgorithm, this);
		DownButton->Bind (wxEVT_BUTTON, &WipeDialog::OnMoveAlgorithm, this);
		AllPassesCheck->Bind (wxEVT_CHECKBOX, [this] (wxCommandEvent &e) { PassCount->Enable (!e.IsChecked()); });
		Bind (wxEVT_THREAD, &WipeDialog::OnFinished, this);
		Bind (wxEVT_TIMER, &WipeDialog::OnProgress, this);
		Bind (wxEVT_CLOSE_WINDOW, &WipeDialog::OnClose, this);
	}

	WipeDialog::~WipeDialog ()
	{
		ProgressTimer.Stop();
		Progress.Cancelled.store (true);
		if (OperationThread)
		{
			Unbind (wxEVT_THREAD, &WipeDialog::OnFinished, this);
			OperationThread->Wait();
			delete OperationThread;
		}
	}

	void WipeDialog::UpdateTargetType ()
	{
		DeviceTarget = VcfWipe::IsRawDevice (FilePath (TargetText->GetValue().wc_str()));
		ConfirmationText->Enable (DeviceTarget && !Running);
		TruncateCheck->Enable (!DeviceTarget && !Running);
		DeleteCheck->Enable (!DeviceTarget && !Running);
	}

	void WipeDialog::OnSelectFile (wxCommandEvent &)
	{
		FilePathList files = Gui->SelectFiles (this, L"Select existing file to wipe", false, false);
		if (!files.empty()) { TargetText->SetValue (wstring (*files.front())); UpdateTargetType(); }
	}

	void WipeDialog::OnSelectDevice (wxCommandEvent &)
	{
		DeviceSelectionDialog dialog (this);
		if (dialog.ShowModal() == wxID_OK && !dialog.SelectedDevice.Path.IsEmpty())
		{
			TargetText->SetValue (wstring (dialog.SelectedDevice.Path));
			UpdateTargetType();
		}
	}

	void WipeDialog::OnDeleteChanged (wxCommandEvent &event)
	{
		if (event.IsChecked()) TruncateCheck->SetValue (true);
	}

	void WipeDialog::OnMoveAlgorithm (wxCommandEvent &event)
	{
		int index = AlgorithmList->GetSelection();
		int destination = index + (event.GetEventObject() == UpButton ? -1 : 1);
		if (index < 0 || destination < 0 || destination >= (int) Algorithms.size()) return;
		bool checked = AlgorithmList->IsChecked (index);
		wxString name = AlgorithmList->GetString (index);
		AlgorithmList->Delete (index);
		AlgorithmList->Insert (name, destination);
		AlgorithmList->Check (destination, checked);
		std::swap (Algorithms[index], Algorithms[destination]);
		AlgorithmList->SetSelection (destination);
	}

	void WipeDialog::SetRunning (bool running)
	{
		Running = running;
		SelectFileButton->Enable (!running);
		SelectDeviceButton->Enable (!running);
		AlgorithmList->Enable (!running);
		AllPassesCheck->Enable (!running);
		PassCount->Enable (!running && !AllPassesCheck->IsChecked());
		VerifyCheck->Enable (!running);
		StartButton->Enable (!running);
		CancelButton->Enable (running);
		CloseButton->Enable (!running);
		UpButton->Enable (!running);
		DownButton->Enable (!running);
		UpdateTargetType();
	}

	void WipeDialog::OnStart (wxCommandEvent &)
	{
		try
		{
			FilePath target (TargetText->GetValue().wc_str());
			if (target.IsEmpty()) throw VcfWipeError ("Select an existing file or a raw device.");
			vector <WipeAlgorithmId> selected;
			for (size_t index = 0; index < Algorithms.size(); ++index)
				if (AlgorithmList->IsChecked ((unsigned int) index)) selected.push_back (Algorithms[index]);
			vector <WipeAlgorithmId> plan = VcfWipe::MakePlan (selected, AllPassesCheck->IsChecked() ? -1 : PassCount->GetValue());
			bool device = VcfWipe::IsRawDevice (target);
			wstring targetText = target;
			if (!Gui->AskYesNo (wxString::Format (L"Permanently overwrite %s using %u pass(es)? This cannot be undone.", targetText.c_str(), (unsigned int) plan.size()), false, true)) return;
			if (device && wstring (ConfirmationText->GetValue().wc_str()) != targetText)
				throw VcfWipeError ("The device confirmation must exactly match its full path.");
			if (DeleteCheck->IsChecked() && !Gui->AskYesNo (L"Also delete the file after overwriting it? Filesystem deletion is not guaranteed physical erasure.", false, true)) return;
			OperationResult = make_shared <Result>();
			OperationResult->Report.PassCount = plan.size();
			Progress.Cancelled.store (false);
			ProgressGauge->SetValue (0);
			StatusText->SetLabel (L"Validating the target...");
			SetRunning (true);
			OperationThread = new Worker (this, target, plan, VerifyCheck->IsChecked(), !device && TruncateCheck->IsChecked(), !device && DeleteCheck->IsChecked(), ConfirmationText->GetValue().wc_str());
			if (OperationThread->Run() != wxTHREAD_NO_ERROR)
			{
				delete OperationThread;
				OperationThread = nullptr;
				SetRunning (false);
				throw VcfWipeError ("Unable to start the wipe worker thread.");
			}
			ProgressTimer.Start (100);
		}
		catch (VeraCryFox::Exception &e) { Gui->ShowError (e); }
		catch (std::exception &e) { Gui->ShowError (wxString::FromUTF8 (e.what())); }
	}

	void WipeDialog::OnCancel (wxCommandEvent &)
	{
		if (!Running) return;
		Progress.Cancelled.store (true);
		CancelButton->Enable (false);
		StatusText->SetLabel (L"Cancelling after the current I/O operation. The target may be partially overwritten.");
	}

	void WipeDialog::OnProgress (wxTimerEvent &)
	{
		if (!Running) return;
		uint64 total = Progress.Total.load(), completed = Progress.Completed.load();
		if (total) ProgressGauge->SetValue ((int) std::min ((uint64) 10000, (uint64) ((long double) completed * 10000 / total)));
		StatusText->SetLabel (wxString::Format (L"Pass %u of %u. Completed %s of %s. Cancellation is cooperative.",
			Progress.CurrentPass.load(), (unsigned int) OperationResult->Report.PassCount,
			Gui->SizeToString (completed).c_str(), Gui->SizeToString (total).c_str()));
	}

	void WipeDialog::OnFinished (wxThreadEvent &)
	{
		ProgressTimer.Stop();
		if (OperationThread) { OperationThread->Wait(); delete OperationThread; OperationThread = nullptr; }
		SetRunning (false);
		ScopeLock lock (OperationResult->AccessMutex);
		if (OperationResult->Succeeded)
		{
			ProgressGauge->SetValue (10000);
			StatusText->SetLabel (OperationResult->Report.Deleted ? L"Wipe completed and verified where requested; file deleted." : L"Wipe completed and verified where requested. Physical erasure is not guaranteed on all storage.");
			if (OperationResult->Report.Deleted) TargetText->Clear();
			Gui->ShowInfo (L"Wiping completed. Review the status and storage-media limitations before relying on the result.");
		}
		else
		{
			StatusText->SetLabel (OperationResult->Cancelled ? L"Cancelled. The target may be partially overwritten." : L"Wipe failed. Do not assume that the target was erased.");
			if (!OperationResult->Cancelled) Gui->ShowError (wxString::FromUTF8 (OperationResult->Error.c_str()));
		}
	}

	void WipeDialog::OnClose (wxCloseEvent &event)
	{
		if (Running && event.CanVeto())
		{
			Progress.Cancelled.store (true);
			StatusText->SetLabel (L"Waiting for the worker to stop safely...");
			event.Veto();
			return;
		}
		event.Skip();
	}
}
