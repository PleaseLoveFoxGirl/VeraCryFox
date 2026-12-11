/*
 Copyright (c) 2013-2026 AM Crypto. All rights reserved.
 Governed by the Apache License 2.0 in the file License.txt.
*/
#ifndef TC_HEADER_Main_Forms_WipeDialog
#define TC_HEADER_Main_Forms_WipeDialog

#include "Forms.h"
#include "Main/Main.h"
#include "Common/VcfWipe.h"
#include <wx/thread.h>

namespace VeraCryFox
{
	class WipeDialog : public wxDialog
	{
	public:
		WipeDialog (wxWindow *parent);
		virtual ~WipeDialog ();

	protected:
		class Worker : public wxThread
		{
		public:
			Worker (WipeDialog *dialog, const FilePath &target, const vector <WipeAlgorithmId> &plan,
				bool verify, bool truncate, bool deleteFile, const wstring &confirmation);
			virtual ExitCode Entry ();
		private:
			WipeDialog *Dialog;
			FilePath Target;
			vector <WipeAlgorithmId> Plan;
			bool Verify, Truncate, DeleteFile;
			wstring Confirmation;
		};

		struct Result
		{
			Result () : Succeeded (false), Cancelled (false) { }
			Mutex AccessMutex;
			bool Succeeded, Cancelled;
			string Error;
			VcfWipeReport Report;
		};

		void OnSelectFile (wxCommandEvent &event);
		void OnSelectDevice (wxCommandEvent &event);
		void OnStart (wxCommandEvent &event);
		void OnCancel (wxCommandEvent &event);
		void OnDeleteChanged (wxCommandEvent &event);
		void OnMoveAlgorithm (wxCommandEvent &event);
		void OnFinished (wxThreadEvent &event);
		void OnProgress (wxTimerEvent &event);
		void OnCloseClick (wxCommandEvent &event) { EndModal (wxID_CLOSE); }
		void OnClose (wxCloseEvent &event);
		void UpdateTargetType ();
		void SetRunning (bool running);

		wxTextCtrl *TargetText, *ConfirmationText;
		wxCheckListBox *AlgorithmList;
		wxCheckBox *AllPassesCheck, *VerifyCheck, *TruncateCheck, *DeleteCheck;
		wxSpinCtrl *PassCount;
		wxStaticText *PassLabel, *StatusText;
		wxGauge *ProgressGauge;
		wxButton *SelectFileButton, *SelectDeviceButton, *StartButton, *CancelButton, *CloseButton;
		wxButton *UpButton, *DownButton;
		wxTimer ProgressTimer;
		VcfWipeProgress Progress;
		shared_ptr <Result> OperationResult;
		Worker *OperationThread;
		bool Running, DeviceTarget;
		vector <WipeAlgorithmId> Algorithms;
	};
}
#endif
