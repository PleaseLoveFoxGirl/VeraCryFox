/*
 Copyright (c) 2013-2026 AM Crypto. All rights reserved.
 Governed by the Apache License 2.0 in the file License.txt.
*/
#ifndef TC_HEADER_Common_VcfWipe
#define TC_HEADER_Common_VcfWipe

#include "Platform/Platform.h"
#include "Common/Wipe.h"
#include <atomic>
#include <stdexcept>

namespace VeraCryFox
{
	struct VcfWipeError : public std::runtime_error
	{
		VcfWipeError (const string &message) : std::runtime_error (message) { }
	};

	struct VcfWipeCancelled : public VcfWipeError
	{
		VcfWipeCancelled (const string &message) : VcfWipeError (message) { }
	};

	struct VcfWipeProgress
	{
		VcfWipeProgress () : Total (0), Completed (0), CurrentPass (0), Cancelled (false) { }
		std::atomic <uint64> Total;
		std::atomic <uint64> Completed;
		std::atomic <uint32> CurrentPass;
		std::atomic <bool> Cancelled;
	};

	struct VcfWipeReport
	{
		VcfWipeReport () : OriginalSize (0), PassCount (0), Verified (false), Truncated (false), Deleted (false) { }
		uint64 OriginalSize;
		size_t PassCount;
		bool Verified, Truncated, Deleted;
	};

	class VcfWipe
	{
	public:
		static vector <WipeAlgorithmId> MakePlan (const vector <WipeAlgorithmId> &algorithms, int totalPasses = -1);
		static bool IsRawDevice (const FilePath &target);
		static VcfWipeReport Execute (const FilePath &target, const vector <WipeAlgorithmId> &plan,
			bool verify, bool truncate, bool deleteFile, const wstring &deviceConfirmation,
			VcfWipeProgress *progress = nullptr);
	};
}
#endif
