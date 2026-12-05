@echo off
pnputil /add-driver "C:\ProgramData\RogueLab\netkvm\netkvm.inf" /install > "C:\ProgramData\RogueLab\nic-install.log" 2>&1
schtasks /Create /F /TN RogueLabConsole /SC ONSTART /RU SYSTEM /RL HIGHEST /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\RogueLab\guest.ps1"
schtasks /Run /TN RogueLabConsole
