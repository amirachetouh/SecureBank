<#
  Durcissement d'un poste de travail Windows 10/11 (poste agent bancaire).
  Usage (PowerShell administrateur) :
     .\windows_hardening.ps1            # audit seulement
     .\windows_hardening.ps1 -Apply     # applique
  Inspiré des CIS Benchmarks et des recommandations ANSSI. Tester d'abord sur une VM.
#>
param([switch]$Apply)

function Do-Step($desc, [scriptblock]$action) {
    if ($Apply) { Write-Host "[+] $desc"; & $action } else { Write-Host "[audit] $desc" }
}

# 1. Pare-feu activé sur tous les profils, entrant bloqué par défaut
Do-Step "Pare-feu : activé, entrant bloqué" {
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True
}

# 2. Désactiver SMBv1 (WannaCry / EternalBlue)
Do-Step "Désactivation SMBv1" {
    Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue
    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
}

# 3. Microsoft Defender : protection temps réel, cloud, PUA, règles ASR
Do-Step "Defender : temps réel + PUA + ASR" {
    Set-MpPreference -DisableRealtimeMonitoring $false -PUAProtection Enabled -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples
    $asr = @(
      "D4F940AB-401B-4EFC-AADC-AD5F3C50688A", # bloquer processus enfants d'Office
      "3B576869-A4EC-4529-8536-B80A7769E899", # bloquer création d'exécutables par Office
      "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550", # bloquer contenu exécutable des e-mails
      "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2"  # bloquer vol d'identifiants LSASS
    )
    foreach ($id in $asr) { Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions Enabled }
}

# 4. Politique de mots de passe et verrouillage
Do-Step "Mots de passe 12+ caractères, verrouillage après 5 échecs" {
    net accounts /minpwlen:12 /maxpwage:90 /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15
}

# 5. Verrouillage automatique de session après 5 minutes
Do-Step "Verrouillage de session après inactivité (300 s)" {
    New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Force | Out-Null
    Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name InactivityTimeoutSecs -Value 300 -Type DWord
}

# 6. Compte Invité désactivé, UAC au niveau maximal
Do-Step "Compte invité désactivé + UAC strict" {
    Disable-LocalUser -Name "Guest" -ErrorAction SilentlyContinue
    Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name EnableLUA -Value 1
    Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name ConsentPromptBehaviorAdmin -Value 2
}

# 7. Désactiver l'exécution automatique des supports amovibles (clés USB)
Do-Step "AutoRun désactivé" {
    New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Force | Out-Null
    Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name NoDriveTypeAutoRun -Value 255 -Type DWord
}

# 8. Bureau à distance désactivé (ou NLA obligatoire si nécessaire)
Do-Step "RDP désactivé" {
    Set-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -Value 1
}

# 9. Désactiver LLMNR (empoisonnement Responder)
Do-Step "LLMNR désactivé" {
    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Force | Out-Null
    Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name EnableMulticast -Value 0 -Type DWord
}

# 10. PowerShell : journalisation des blocs de script
Do-Step "Journalisation PowerShell" {
    New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
    Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1
}

# 11. Audit des événements de sécurité
Do-Step "Stratégie d'audit (connexions, comptes, privilèges)" {
    auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable
    auditpol /set /category:"Account Logon" /success:enable /failure:enable
    auditpol /set /category:"Account Management" /success:enable /failure:enable
    auditpol /set /category:"Privilege Use" /failure:enable
}

# Rapport
Write-Host "`n== État actuel =="
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction | Format-Table
Write-Host "SMBv1 :" (Get-SmbServerConfiguration).EnableSMB1Protocol
Write-Host "BitLocker (C:) :" ((Get-BitLockerVolume -MountPoint C: -ErrorAction SilentlyContinue).ProtectionStatus)
Write-Host "Recommandé en plus : activer BitLocker (manage-bde -on C:), comptes utilisateurs non-administrateurs."
