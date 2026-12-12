@echo off
setlocal EnableExtensions
if /i not "%SystemDrive%"=="X:" goto failed
set "MATCHVM="
for /f "tokens=1,2,*" %%A in ('reg query HKLM\HARDWARE\DESCRIPTION\System\BIOS /v SystemProductName') do if /i "%%A"=="SystemProductName" if /i "%%C"=="Rogue Acceptance VM" set "MATCHVM=1"
if not defined MATCHVM goto failed
for %%D in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do if exist "%%D:\ProgramData\RogueLab\guest.ps1" (
    copy /y "%~dp0guest.ps1" "%%D:\ProgramData\RogueLab\guest.ps1" || goto failed
    if exist "%~dp0viogpudo.inf" (
        dism /Image:%%D:\ /Add-Driver /Driver:"%~dp0viogpudo.inf" /LogPath:"%%D:\ProgramData\RogueLab\display-dism.log" || goto failed
    )
    wpeutil shutdown
    exit /b
)
:failed
echo Could not update the acceptance guest console.
cmd /k
