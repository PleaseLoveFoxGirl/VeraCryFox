The upstream EFI bootloader source used by VeraCrypt is available at: https://github.com/veracrypt/VeraCrypt-DCS

VeraCrypt-DCS uses EDK II as its UEFI development environment and is licensed under LGPL:
https://github.com/veracrypt/VeraCrypt-DCS/blob/master/LICENSE

VeraCryFox EFI bootloader source and binaries have not yet been integrated into this tree.
The following upstream reference build instructions are retained for lineage documentation only;
they do not produce a VeraCryFox bootloader and must not be used as a substitute for a signed,
tested fork-specific boot component. Visual Studio 2010 SP1 is an upstream requirement.
  * Clone EDK: git clone https://github.com/tianocore/edk2.git edk2
  * Switch to the upstream UDK2015 branch: git checkout UDK2015
  * Clone VeraCrypt-DCS as DcsPkg inside edk2: git clone https://github.com/veracrypt/VeraCrypt-DCS.git DcsPkg
  * Switch to the upstream VeraCrypt_1.18 branch: git checkout VeraCrypt_1.18
  * Setup EDK by typing edksetup.bat at the root of folder edk2
  * Change directory to DcsPkg and then type setenv.bat.
  * Change directory to DcsPkg\Library\VeraCryptLib and then type mklinks_src.bat; provide the VeraCrypt src path.
  * change directory to DcsPkg and then type dcs_bld.bat X64Rel
  * After the build is finished, EFI bootloader files will be present at edk2\Build\DcsPkg\RELEASE_VS2010x86\X64
