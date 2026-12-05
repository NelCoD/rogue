@echo off
setlocal EnableExtensions
set "SRC=%~dp0"
set "LOG=X:\RogueLab-boot.log"
if /i not "%SystemDrive%"=="X:" goto failed
if not exist "%SRC%ROGUE-QA.TAG" goto failed
set "MATCHVM="
for /f "tokens=1,2,*" %%A in ('reg query HKLM\HARDWARE\DESCRIPTION\System\BIOS /v SystemProductName') do if /i "%%A"=="SystemProductName" if /i "%%C"=="Rogue Acceptance VM" set "MATCHVM=1"
if not defined MATCHVM goto failed
set "OSVOL="
for %%D in (C D E F G H I J K L M N O P Q R T U V W Y Z) do if exist %%D:\Windows\System32\config\SYSTEM if exist %%D:\Windows\System32\winload.efi set "OSVOL=%%D:"
if not defined OSVOL goto failed
echo Found offline Windows on %OSVOL% > "%LOG%"
(
echo select disk 0
echo select partition 1
echo assign letter=S
echo exit
) > X:\RogueLab-esp.txt
diskpart /s X:\RogueLab-esp.txt >> "%LOG%" 2>&1
if not exist S:\ goto failed
bcdboot "%OSVOL%\Windows" /s S: /f UEFI /v >> "%LOG%" 2>&1 || goto failed
if not exist S:\EFI\Microsoft\Boot\BCD goto failed
if not exist S:\EFI\Boot mkdir S:\EFI\Boot
if not exist S:\EFI\Boot\bootx64.efi copy /y S:\EFI\Microsoft\Boot\bootmgfw.efi S:\EFI\Boot\bootx64.efi >> "%LOG%" || goto failed
if not exist "%OSVOL%\Windows\Panther" mkdir "%OSVOL%\Windows\Panther"
copy /y "%SRC%settings.xml" "%OSVOL%\Windows\Panther\unattend.xml" >> "%LOG%" || goto failed
if not exist "%OSVOL%\ProgramData\RogueLab" mkdir "%OSVOL%\ProgramData\RogueLab"
for %%F in (guest.ps1 snapshot.ps1 canaries.ps1) do copy /y "%SRC%%%F" "%OSVOL%\ProgramData\RogueLab\%%F" >> "%LOG%" || goto failed
if not exist "%OSVOL%\ProgramData\RogueLab\netkvm" mkdir "%OSVOL%\ProgramData\RogueLab\netkvm"
for %%F in (netkvm.cat netkvm.inf netkvm.sys netkvmp.exe) do copy /y "%SRC%netkvm\%%F" "%OSVOL%\ProgramData\RogueLab\netkvm\%%F" >> "%LOG%" || goto failed
if not exist "%OSVOL%\Windows\Setup\Scripts" mkdir "%OSVOL%\Windows\Setup\Scripts"
copy /y "%SRC%complete.cmd" "%OSVOL%\Windows\Setup\Scripts\SetupComplete.cmd" >> "%LOG%" || goto failed
echo ROGUE-LAB-BCD-READY >> "%LOG%"
copy /y "%LOG%" "%OSVOL%\Windows\Panther\RogueLab-boot.log" >nul
echo ROGUE-LAB-BCD-READY
wpeutil shutdown
exit /b
:failed
if exist "%LOG%" type "%LOG%"
echo ROGUE-LAB-BOOT-REPAIR-FAILED
cmd /k
