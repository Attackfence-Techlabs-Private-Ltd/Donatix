@echo off
rem Installs whatever Donatix needs that is missing, then creates the scheduled tasks.
setlocal

rem Administrator rights are needed to create the tasks
fltmc >nul 2>&1
if errorlevel 1 (
    echo Requesting administrator rights...
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

for %%i in ("%~dp0..") do set "root=%%~fi"

python --version >nul 2>&1
if errorlevel 1 (
    echo Python is not installed. Installing...
    rem For all users: a per-user install lands in the elevated account, so the
    rem real user gets no PATH entry and nothing to open DonatixPanel.pyw with
    call :winget Python.Python.3.11 --scope machine --override "/quiet InstallAllUsers=1 PrependPath=1 Include_launcher=1 AssociateFiles=1" || goto :failed
    rem This window still has the old PATH
    set "PATH=%ProgramFiles%\Python311;%ProgramFiles%\Python311\Scripts;%PATH%"
)
python --version >nul 2>&1 || goto :failed
echo Python is installed.

if exist "C:\Program Files\Wireshark\tshark.exe" (
    echo Wireshark is already installed.
) else (
    echo Wireshark is not installed. Installing, keep Npcap ticked in its setup window...
    call :winget WiresharkFoundation.Wireshark --interactive || goto :failed
)

for %%p in (aiohttp matplotlib) do (
    python -c "import %%p" >nul 2>&1
    if errorlevel 1 (
        echo %%p is not installed. Installing...
        python -m pip install %%p || goto :failed
    ) else (
        echo %%p is already installed.
    )
)

rem The Python that has the packages; Setup starts the panel and makes its shortcuts with it,
rem since a Store or launcher-less Python leaves nothing registered to open .pyw files
python -c "import os,sys;print(os.path.join(os.path.dirname(sys.executable),'pythonw.exe'))" > "%~dp0pythonw.txt" || goto :failed

rem dga_evaluate.exe only looks for its database under C:\Donatix
if not exist C:\Donatix mklink /J C:\Donatix "%root%" >nul

for %%f in ("%~dp0scripts\services\*.bat") do call "%%f"

rem schtasks creates tasks that only start on AC power, so a laptop on battery would never capture.
rem No time limit either: the capture task loops forever and the 72 hour default would kill it.
powershell -NoProfile -Command "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0 -MultipleInstances IgnoreNew; foreach ($t in 'DNSDataAnalytics','TiAnalytics','findBeaconingHosts','DGAEvaluation','findDnsTunnelingHosts','TsharkQuery') { Set-ScheduledTask -TaskName $t -Settings $s | Out-Null }" || goto :failed

echo.
echo Donatix is installed.
rem Setup carries on by itself and opens the console; run by hand, the window stays readable
if /i not "%~1"=="/setup" pause
exit /b 0

:winget
where winget >nul 2>&1
if errorlevel 1 (
    echo winget is not available. Install %~1 manually and run install.bat again.
    exit /b 1
)
winget install --id %~1 -e --accept-package-agreements --accept-source-agreements %2 %3 %4 %5
exit /b

:failed
echo.
echo Installation failed, see the message above.
pause
exit /b 1
