# Turns on PowerShell Script Block Logging (Event ID 4104) and Module Logging (4103)
# on the Windows endpoint. Run in an administrator PowerShell.
$sb = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $sb -Force | Out-Null
Set-ItemProperty -Path $sb -Name EnableScriptBlockLogging -Value 1

$ml = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
New-Item -Path "$ml\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path $ml -Name EnableModuleLogging -Value 1
Set-ItemProperty -Path "$ml\ModuleNames" -Name '*' -Value '*'
