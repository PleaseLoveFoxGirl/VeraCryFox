/*
 Copyright (c) 2013-2026 AM Crypto. All rights reserved.
 Governed by the Apache License 2.0 in the file License.txt.
*/
#include "VcfWipe.h"
#include "Core/Core.h"
#include "Core/RandomNumberGenerator.h"
#include "Platform/File.h"
#include "Volume/Hash.h"
#ifdef TC_UNIX
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#endif
#ifdef TC_LINUX
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <linux/fs.h>
#include <set>
#endif

namespace VeraCryFox
{
	vector <WipeAlgorithmId> VcfWipe::MakePlan (const vector <WipeAlgorithmId> &algorithms, int totalPasses)
	{
		if (algorithms.empty() || totalPasses == 0 || totalPasses < -1 || totalPasses > 1024)
			throw VcfWipeError ("At least one valid wipe algorithm and 1..1024 total passes are required.");
		vector <WipeAlgorithmId> expanded;
		foreach (WipeAlgorithmId algorithm, algorithms)
		{
			int count = GetWipePassCount (algorithm);
			if (count <= 0) throw VcfWipeError ("Unsupported wipe algorithm.");
			for (int pass = 0; pass < count; ++pass) expanded.push_back (algorithm);
		}
		if (totalPasses < 0) return expanded;
		vector <WipeAlgorithmId> result;
		result.reserve ((size_t) totalPasses);
		for (int pass = 0; pass < totalPasses; ++pass)
			result.push_back (expanded[(size_t) pass % expanded.size()]);
		return result;
	}

	bool VcfWipe::IsRawDevice (const FilePath &target)
	{
		if (target.IsBlockDevice() || target.IsCharacterDevice()) return true;
#ifdef TC_WINDOWS
		wstring path = target;
		if (path.compare (0, 4, L"\\\\.\\") == 0)
		{
			if (path.compare (0, 17, L"\\\\.\\PhysicalDrive") == 0) return true;
			if (path.size() == 7 && path[5] == L':') return true;
		}
#endif
		return false;
	}

	static void RejectAnyMount (const HostDevice &device)
	{
		if (!device.MountPoint.IsEmpty()) throw VcfWipeError ("The selected device or one of its partitions is mounted. Unmount it before wiping.");
		foreach_ref (const HostDevice &partition, device.Partitions) RejectAnyMount (partition);
	}

	static bool ValidateDeviceMounts (const HostDevice &device, const FilePath &target)
	{
		if (device.Path == target)
		{
			RejectAnyMount (device);
			return true;
		}
		foreach_ref (const HostDevice &partition, device.Partitions)
			if (ValidateDeviceMounts (partition, target)) return true;
		return false;
	}

#ifdef TC_LINUX
	static dev_t ReadLinuxDeviceId (const string &path)
	{
		FILE *stream = fopen (path.c_str(), "r");
		if (!stream) throw VcfWipeError ("Unable to validate the kernel device identity: " + path);
		finally_do_arg (FILE *, stream, { fclose (finally_arg); });
		unsigned int majorNumber, minorNumber;
		if (fscanf (stream, "%u:%u", &majorNumber, &minorNumber) != 2)
			throw VcfWipeError ("Invalid kernel device identity: " + path);
		return makedev (majorNumber, minorNumber);
	}

	static string LinuxDeviceSysfsPath (dev_t device)
	{
		stringstream path;
		path << "/sys/dev/block/" << major (device) << ":" << minor (device);
		return path.str();
	}

	static void CheckLinuxDeviceFamily (dev_t device, const set <dev_t> &mounted, unsigned int depth = 0)
	{
		if (depth > 32) throw VcfWipeError ("The device dependency tree is too deep to validate safely.");
		if (mounted.find (device) != mounted.end())
			throw VcfWipeError ("The selected device, a partition or a dependent mapping device is mounted. Unmount it before wiping.");
		string base = LinuxDeviceSysfsPath (device);
		DIR *directory = opendir (base.c_str());
		if (!directory) throw VcfWipeError ("The selected raw device is not registered in sysfs; wiping has been refused.");
		finally_do_arg (DIR *, directory, { closedir (finally_arg); });
		while (struct dirent *entry = readdir (directory))
		{
			string name = entry->d_name;
			if (name == "." || name == "..") continue;
			string path = base + "/" + name;
			struct stat info;
			if (lstat ((path + "/partition").c_str(), &info) == 0)
				CheckLinuxDeviceFamily (ReadLinuxDeviceId (path + "/dev"), mounted, depth + 1);
		}
		string holdersPath = base + "/holders";
		DIR *holders = opendir (holdersPath.c_str());
		if (!holders) return;
		finally_do_arg (DIR *, holders, { closedir (finally_arg); });
		while (struct dirent *entry = readdir (holders))
		{
			string name = entry->d_name;
			if (name == "." || name == "..") continue;
			CheckLinuxDeviceFamily (ReadLinuxDeviceId (holdersPath + "/" + name + "/dev"), mounted, depth + 1);
		}
	}

	static uint64 ValidateLinuxDevice (int handle, dev_t device)
	{
		FILE *mounts = fopen ("/proc/self/mountinfo", "r");
		if (!mounts) throw VcfWipeError ("Unable to read kernel mount information; wiping has been refused.");
		finally_do_arg (FILE *, mounts, { fclose (finally_arg); });
		set <dev_t> mounted;
		char line[8192];
		while (fgets (line, sizeof (line), mounts))
		{
			if (!strchr (line, '\n') && !feof (mounts)) throw VcfWipeError ("Invalid kernel mount information.");
			unsigned int majorNumber, minorNumber;
			if (sscanf (line, "%*s %*s %u:%u", &majorNumber, &minorNumber) != 2)
				throw VcfWipeError ("Unable to parse kernel mount information; wiping has been refused.");
			mounted.insert (makedev (majorNumber, minorNumber));
		}
		if (ferror (mounts)) throw VcfWipeError ("Unable to read all kernel mount information.");
		CheckLinuxDeviceFamily (device, mounted);
		uint64 size;
		if (ioctl (handle, BLKGETSIZE64, &size) != 0 || size == 0)
			throw VcfWipeError ("Unable to determine the opened raw device's size.");
		return size;
	}
#endif

	static void CheckCancelled (VcfWipeProgress *progress)
	{
		if (progress && progress->Cancelled.load()) throw VcfWipeCancelled ("Wipe cancelled; the target may be partially overwritten.");
	}

	VcfWipeReport VcfWipe::Execute (const FilePath &target, const vector <WipeAlgorithmId> &plan,
		bool verify, bool truncate, bool deleteFile, const wstring &deviceConfirmation,
		VcfWipeProgress *progress)
	{
		if (plan.empty() || plan.size() > 1024 || target.IsEmpty()) throw VcfWipeError ("Invalid wipe target or plan.");
		wstring targetText = target;
#ifdef TC_UNIX
		struct stat validatedStat;
		if (lstat (string (target).c_str(), &validatedStat) != 0 || S_ISLNK (validatedStat.st_mode))
			throw VcfWipeError ("The target must be an existing non-symlink file or device.");
#endif
		bool device = IsRawDevice (target);
		if (device)
		{
			if (deviceConfirmation != targetText) throw VcfWipeError ("Raw-device wiping requires the exact full-path confirmation.");
			if (!Core.get()) throw VcfWipeError ("Device validation service is unavailable.");
			if (Core->IsVolumeMounted (VolumePath (target))) throw VcfWipeError ("The selected encrypted device is mounted.");
#ifndef TC_LINUX
			HostDeviceList devices = Core->GetHostDevices();
			bool found = false;
			foreach_ref (const HostDevice &host, devices) found = ValidateDeviceMounts (host, target) || found;
			if (!found) throw VcfWipeError ("The raw device cannot be validated; wiping has been refused.");
#endif
		}
		else
		{
			// Reject symlinks, directories and special files rather than following them.
			if (!target.IsFile()) throw VcfWipeError ("The wipe target is not a regular file.");
			if (Core.get() && Core->IsVolumeMounted (VolumePath (target))) throw VcfWipeError ("The selected encrypted container is mounted.");
		}

		File file;
		file.Open (target, File::OpenReadWrite, File::ShareNone, device ? File::ExclusiveWrite : File::FlagsNone);
#ifdef TC_UNIX
		struct stat openedStat;
		if (fstat (file.GetSystemHandle(), &openedStat) != 0
			|| openedStat.st_dev != validatedStat.st_dev || openedStat.st_ino != validatedStat.st_ino
			|| (!device && !S_ISREG (openedStat.st_mode)) || (device && !S_ISBLK (openedStat.st_mode)
#ifndef TC_LINUX
				&& !S_ISCHR (openedStat.st_mode)
#endif
			))
			throw VcfWipeError ("The target changed or is not a regular file or supported raw device; wiping has been refused.");
#endif
#ifdef TC_LINUX
		uint64 size = device ? ValidateLinuxDevice (file.GetSystemHandle(), openedStat.st_rdev) : file.Length();
#else
		uint64 size = device ? Core->GetDeviceSize (target) : file.Length();
#endif
		if (size > (uint64) -1 / plan.size() / (verify ? 2 : 1)) throw VcfWipeError ("Wipe progress range is too large.");
		if (progress)
		{
			progress->Total.store (size * plan.size() * (verify ? 2 : 1));
			progress->Completed.store (0);
			progress->CurrentPass.store (0);
		}
		RandomNumberGenerator::Start();
		VcfWipeReport report;
		report.OriginalSize = size;
		report.PassCount = plan.size();
		const size_t chunkSize = 1024 * 1024;
		Buffer buffer (chunkSize);

		for (size_t passIndex = 0; passIndex < plan.size(); ++passIndex)
		{
			CheckCancelled (progress);
			if (progress) progress->CurrentPass.store ((uint32) passIndex + 1);
			WipeAlgorithmId algorithm = plan[passIndex];
			int algorithmPass = 1;
			for (size_t previous = 0; previous < passIndex; ++previous)
				if (plan[previous] == algorithm) ++algorithmPass;
			SecureBuffer randomChars (TC_WIPE_RAND_CHAR_COUNT);
			RandomNumberGenerator::GetData (randomChars, true);
			Sha256 expectedHash;
			expectedHash.Init();
			file.SeekAt (0);
			uint64 remaining = size;
			while (remaining)
			{
				CheckCancelled (progress);
				size_t length = (size_t) std::min (remaining, (uint64) chunkSize);
				if (!WipeBuffer (algorithm, (uint8 *) randomChars.Ptr(), algorithmPass, buffer.Ptr(), length))
					RandomNumberGenerator::GetData (buffer.GetRange (0, length), true);
				file.Write (buffer.GetRange (0, length));
				expectedHash.ProcessData (buffer.GetRange (0, length));
				remaining -= length;
				if (progress) progress->Completed.fetch_add (length);
			}
			file.Flush();
			if (verify && size)
			{
				Sha256 actualHash;
				actualHash.Init();
				file.SeekAt (0);
				remaining = size;
				while (remaining)
				{
					CheckCancelled (progress);
					size_t length = (size_t) std::min (remaining, (uint64) chunkSize);
					if (file.Read (buffer.GetRange (0, length)) != length) throw VcfWipeError ("Unexpected end of target during readback verification.");
					actualHash.ProcessData (buffer.GetRange (0, length));
					remaining -= length;
					if (progress) progress->Completed.fetch_add (length);
				}
				SecureBuffer expected (32), actual (32);
				expectedHash.GetDigest (expected);
				actualHash.GetDigest (actual);
				if (memcmp (expected.Ptr(), actual.Ptr(), 32) != 0) throw VcfWipeError ("Readback verification failed; the target is not securely wiped.");
			}
		}
		if (!device && truncate)
		{
			file.SetLength (0);
			file.Flush();
			report.Truncated = true;
		}
		file.Close();
		if (!device && deleteFile)
		{
#ifdef TC_UNIX
			struct stat deleteStat;
			if (lstat (string (target).c_str(), &deleteStat) != 0 || S_ISLNK (deleteStat.st_mode)
				|| deleteStat.st_dev != openedStat.st_dev || deleteStat.st_ino != openedStat.st_ino || !S_ISREG (deleteStat.st_mode))
				throw VcfWipeError ("The file identity changed before deletion; the overwritten file has not been deleted.");
#endif
			target.Delete();
			report.Deleted = true;
		}
		report.Verified = verify;
		buffer.Free();
		return report;
	}
}
