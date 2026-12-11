PATH=%PATH%;%WSDK81%\bin\x86

set VC_VERSION=1.27.0
set VC_VERSION_NBRE=1.27.0
set SIGNINGPATH=%~dp0
cd %SIGNINGPATH%

rem sign using SHA-256
signtool sign /v /sha1 86E1D426731E79117452F090188A828426B29B5F /ac GlobalSign_SHA256_EV_CodeSigning_CA.cer /fd sha256 /tr http://timestamp.digicert.com /td SHA256 "..\Release\Setup Files\veracryfox-x64.sys" "..\Release\Setup Files\veracryfox-arm64.sys"

signtool sign /v /sha1 86E1D426731E79117452F090188A828426B29B5F /ac GlobalSign_SHA256_EV_CodeSigning_CA.cer /fd sha256 /tr http://timestamp.digicert.com /td SHA256 "..\Release\Setup Files\VeraCryFox-x64.exe" "..\Release\Setup Files\VeraCryFox Format-x64.exe" "..\Release\Setup Files\VeraCryFoxExpander-x64.exe" "..\Release\Setup Files\VeraCryFox-arm64.exe" "..\Release\Setup Files\VeraCryFox Format-arm64.exe" "..\Release\Setup Files\VeraCryFoxExpander-arm64.exe" "..\Release\Setup Files\VeraCryFox COMReg.exe" "..\Release\Setup Files\VeraCryFoxSetup.dll"

rem create setup and MSI
cd "..\Release\Setup Files\"
copy ..\..\LICENSE .
copy ..\..\License.txt .
copy ..\..\NOTICE .
copy ..\..\Resources\Texts\License.rtf .
copy ..\..\Common\VeraCryFox.ico .
copy ..\..\Setup\VeraCryFox_setup_background.bmp .
copy ..\..\Setup\VeraCryFox_setup.bmp .
copy ..\..\Setup\Setup.ico .
del *.xml
rmdir /S /Q Languages
mkdir Languages
copy /V /Y ..\..\..\Translations\*.xml Languages\.
del Languages.zip
tar -a -cf Languages.zip Languages
rmdir /S /Q docs
mkdir docs\html\en
mkdir docs\EFI-DCS
xcopy /E /V /Y ..\..\..\doc\html\* docs\html\.
copy "..\..\..\doc\chm\VeraCryFox User Guide*.chm" docs\.
copy "..\..\..\doc\EFI-DCS\*.pdf" docs\EFI-DCS\.
del docs.zip
tar -a -cf docs.zip docs
"VeraCryFox Setup.exe" /p
"VeraCryFox Portable.exe" /p

del LICENSE
del License.txt
del NOTICE
del License.rtf
del VeraCryFox.ico
del VeraCryFox_setup_background.bmp
del VeraCryFox_setup.bmp
del Setup.ico
del "VeraCryFox User Guide*.chm"
del Languages.zip
del docs.zip
rmdir /S /Q Languages
rmdir /S /Q docs

cd %SIGNINGPATH%

rem sign Setup using SHA-256
signtool sign /v /sha1 86E1D426731E79117452F090188A828426B29B5F /ac GlobalSign_SHA256_EV_CodeSigning_CA.cer /fd sha256 /tr http://timestamp.digicert.com /td SHA256 "..\Release\Setup Files\VeraCryFox Setup %VC_VERSION%.exe" "..\Release\Setup Files\VeraCryFox Portable %VC_VERSION%.exe" 

pause
