/* Explicit isolated-target integration tests for the native wipe engine. */
#include "System.h"
#include "Common/VcfWipe.h"
#include "Core/Core.h"
#include "Core/RandomNumberGenerator.h"
#include <fstream>
#include <iterator>

using namespace VeraCryFox;
static unsigned int Passed;
static void Check (bool condition, const char *message)
{
	if (!condition) throw VcfWipeError (message);
	++Passed;
}
static vector <uint8> ReadAll (const string &path)
{
	std::ifstream input (path.c_str(), std::ios::binary);
	return vector <uint8> (std::istreambuf_iterator <char> (input), std::istreambuf_iterator <char>());
}
static void WriteAll (const string &path, size_t size)
{
	std::ofstream output (path.c_str(), std::ios::binary | std::ios::trunc);
	vector <char> data (size);
	for (size_t i = 0; i < size; ++i) data[i] = (char) (i * 131 + 17);
	output.write (data.data(), data.size());
	Check (output.good(), "Unable to create an isolated test file");
}
static void ExpectRefusal (const FilePath &path, const vector <WipeAlgorithmId> &plan, const wstring &confirmation = L"")
{
	bool refused = false;
	try { VcfWipe::Execute (path, plan, true, false, false, confirmation); }
	catch (VcfWipeCancelled &) { throw; }
	catch (...) { refused = true; }
	Check (refused, "An unsafe wipe was not refused");
}
int main (int argc, char **argv)
{
	try
	{
		wxInitializer wx;
		Check (wx.IsOk(), "wx initialization failed");
		Core.reset (CoreDirect.release());
		Core->Init();
		RandomNumberGenerator::Start();
		vector <WipeAlgorithmId> empty;
		bool refused = false;
		try { VcfWipe::MakePlan (empty); } catch (...) { refused = true; }
		Check (refused, "Empty wipe plan accepted");
		vector <WipeAlgorithmId> sequence = VcfWipe::MakePlan (vector <WipeAlgorithmId> { TC_WIPE_ZERO, TC_WIPE_FF }, 5);
		Check (sequence.size() == 5 && sequence[0] == TC_WIPE_ZERO && sequence[1] == TC_WIPE_FF && sequence[4] == TC_WIPE_ZERO, "Combined pass sequence is wrong");
		const string root = "/tmp/vcfox-wipe-tests";
		mkdir (root.c_str(), 0700);
		const string filePath = root + "/unaligned.bin";
		WriteAll (filePath, 2 * 1024 * 1024 + 123);
		vector <WipeAlgorithmId> patterns { TC_WIPE_ZERO, TC_WIPE_FF, TC_WIPE_AA, TC_WIPE_55 };
		VcfWipeProgress progress;
		VcfWipeReport report = VcfWipe::Execute (filePath, patterns, true, false, false, L"", &progress);
		Check (report.OriginalSize == 2 * 1024 * 1024 + 123 && report.PassCount == 4 && report.Verified, "Non-aligned wipe report is wrong");
		vector <uint8> data = ReadAll (filePath);
		Check (data.size() == 2 * 1024 * 1024 + 123 && std::count_if (data.begin(), data.end(), [] (uint8 b) { return b == 0x55; }) == static_cast <std::ptrdiff_t> (data.size()), "Last pattern or non-aligned tail is wrong");
		Check (progress.Completed == progress.Total && progress.Total == static_cast <uint64> (data.size()) * 8, "Verified progress accounting is wrong");
		report = VcfWipe::Execute (filePath, vector <WipeAlgorithmId> { TC_WIPE_ZERO }, true, true, false, L"");
		Check (report.Truncated && FilePath (filePath).IsFile() && ReadAll (filePath).empty(), "Truncate after wipe failed");
		WriteAll (filePath, 65539);
		report = VcfWipe::Execute (filePath, vector <WipeAlgorithmId> { TC_WIPE_AA }, true, true, true, L"");
		Check (report.Deleted && !FilePath (filePath).IsFile(), "Delete after wipe failed");
		WriteAll (filePath, 4099);
		const string linkPath = root + "/link";
		unlink (linkPath.c_str());
		Check (symlink (filePath.c_str(), linkPath.c_str()) == 0, "Unable to make symlink test");
		ExpectRefusal (linkPath, vector <WipeAlgorithmId> { TC_WIPE_ZERO });
		ExpectRefusal (root, vector <WipeAlgorithmId> { TC_WIPE_ZERO });
		ExpectRefusal ("/dev/null", vector <WipeAlgorithmId> { TC_WIPE_ZERO }, L"/dev/null");
		data = ReadAll (filePath);
		Check (data.size() == 4099 && data[123] == (uint8) (123 * 131 + 17), "A refused target was modified");
		VcfWipeProgress cancelledProgress;
		cancelledProgress.Cancelled = true;
		bool cancelled = false;
		try { VcfWipe::Execute (filePath, vector <WipeAlgorithmId> { TC_WIPE_ZERO }, true, false, false, L"", &cancelledProgress); }
		catch (VcfWipeCancelled &) { cancelled = true; }
		Check (cancelled && ReadAll (filePath) == data, "Pre-start cancellation changed data");
		unlink (linkPath.c_str());
		unlink (filePath.c_str());
		rmdir (root.c_str());
		if (argc == 3 && string (argv[1]) == "--isolated-device")
		{
			FilePath device (argv[2]);
			Check (device.IsBlockDevice(), "Test target is not a block device");
			ExpectRefusal (device, vector <WipeAlgorithmId> { TC_WIPE_ZERO });
			ExpectRefusal (device, vector <WipeAlgorithmId> { TC_WIPE_ZERO }, L"incorrect-confirmation");
			bool found = false;
			foreach_ref (const HostDevice &host, Core->GetHostDevices())
				if (host.Path == device) found = true;
			Check (found, "Attached isolated loop device is missing from the native device list");
			report = VcfWipe::Execute (device, vector <WipeAlgorithmId> { TC_WIPE_ZERO }, true, false, false, wstring (device));
			data = ReadAll (string (device));
			Check (report.Verified && std::count_if (data.begin(), data.end(), [] (uint8 b) { return b == 0; }) == static_cast <std::ptrdiff_t> (data.size()), "Isolated raw-device wipe verification failed");
		}
		std::cout << "VCF_WIPE_TESTS_PASSED=" << Passed << std::endl;
		return 0;
	}
	catch (VeraCryFox::Exception &e) { std::cerr << "VCF_WIPE_TEST_FAILED: " << e.what() << std::endl; return 2; }
	catch (std::exception &e) { std::cerr << "VCF_WIPE_TEST_FAILED: " << e.what() << std::endl; return 1; }
}
