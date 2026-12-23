# Drishti SOC - Windows attack simulation (run ONLY on our own Windows lab VM)
# Owner: Gaurav (Attack Lead)
#
# Open PowerShell "as Administrator" on the Windows VM, then run:
#   Set-ExecutionPolicy -Scope Process Bypass
#   .\win_attacks.ps1 -KaliIP 192.168.43.50
#
# Each step copies a real attacker behaviour, but harmless.
param([string]$KaliIP = "192.168.43.50")

function Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Yellow; Start-Sleep -Seconds 2 }

Step "1. Failed logins (password guessing) - creates Security event 4625"
1..8 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:fakeadmin "WrongPass$_" 2>$null | Out-Null }
net use \\127.0.0.1\IPC$ /delete 2>$null | Out-Null

Step "2. Discovery commands - whoami, net user, net localgroup"
whoami /all | Out-Null
net user | Out-Null
net localgroup Administrators | Out-Null

Step "3. Encoded PowerShell command (harmless text)"
$cmd = 'Write-Output "Drishti SOC test - harmless encoded command"'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
powershell.exe -NoProfile -EncodedCommand $enc

Step "4. Create a test user and add it to Administrators (4720, 4732)"
net user drishti_test "Dr1shti@Test2027" /add | Out-Null
net localgroup Administrators drishti_test /add | Out-Null

Step "5. Scheduled task (persistence)"
schtasks /create /tn "DrishtiTest" /tr "cmd.exe /c echo drishti" /sc once /st 23:59 /f | Out-Null

Step "6. Connection to port 4444 on the Kali VM (start 'nc -lvnp 4444' on Kali first)"
Test-NetConnection -ComputerName $KaliIP -Port 4444 -WarningAction SilentlyContinue | Out-Null

Step "7. Clean up (remove test user and task)"
schtasks /delete /tn "DrishtiTest" /f | Out-Null
net user drishti_test /delete | Out-Null

Write-Host "`nDone. Check the Drishti SOC dashboard." -ForegroundColor Green
Write-Host "Optional last step (log clearing, event 1102): wevtutil cl Security" -ForegroundColor Cyan
