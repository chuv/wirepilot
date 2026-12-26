; Interactively install a complete x64 build. Do not fetch or execute external tools.
Unicode true
RequestExecutionLevel admin
ManifestDPIAware true
SetCompressor /SOLID lzma
SetDateSave off
CRCCheck force
AllowSkipFiles off
Name "WirePilot ${VERSION}"
OutFile "${OUTPUT}"
Icon "..\..\src-tauri\icons\icon.ico"
UninstallIcon "..\..\src-tauri\icons\icon.ico"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "WirePilot"
VIAddVersionKey "FileDescription" "WirePilot setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "WirePilot contributors"

!include "x64.nsh"
!include "FileFunc.nsh"
!include "${PAYLOAD}"
!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\WirePilotDesktop"
!define APP "$INSTDIR\WirePilot.exe"
!define LINK "$SMPROGRAMS\WirePilot.lnk"
Var Stage
Var Instance
Var Update

Page instfiles
UninstPage instfiles

!macro Initialize
    IfSilent 0 +2
    Abort
    ${IfNot} ${RunningX64}
        MessageBox MB_ICONSTOP "WirePilot requires 64-bit Windows."
        Abort
    ${EndIf}
    SetRegView 64
    SetShellVarContext all
    ; A command-line /D override must never select the elevated target.
    StrCpy $INSTDIR "$PROGRAMFILES64\WirePilot Desktop"
!macroend

Function .onInit
    !insertmacro Initialize
    ${GetParameters} $0
    ClearErrors
    ${GetOptions} $0 "/UPDATE" $1
    IfErrors +2
    StrCpy $Update "1"
    MessageBox MB_OKCANCEL|MB_ICONINFORMATION \
        "Install WirePilot ${VERSION} for all users?$\r$\n$\r$\nSetup preserves your existing sign-in choice, including an elevated sign-in task. It will not enable startup if disabled.$\r$\n$\r$\nQuit WirePilot from the system tray before continuing. This can disconnect the VPN." IDOK +2
    Abort
FunctionEnd

Function un.onInit
    !insertmacro Initialize
    MessageBox MB_OKCANCEL|MB_ICONQUESTION \
        "Uninstall WirePilot and remove this version's sign-in registration for the current user? Settings and protected copies will be kept. Quit WirePilot from the tray first." IDOK +2
    Abort
FunctionEnd

; The Tauri single-instance plugin owns <identifier>-sim even with a hidden
; window. Wait for normal shutdown, then reserve the name until publication.
!macro WaitForExit
retry:
    ; The plugin releases its mutex during RunEvent::Exit. When its hidden
    ; window is still present, also wait for the OS process handle itself.
    FindWindow $0 "dev.wirepilot.desktop-sic" "dev.wirepilot.desktop-siw"
    StrCmp $0 0 reserve
    System::Call 'user32::GetWindowThreadProcessId(p r0, *i .r1)'
    System::Call 'kernel32::OpenProcess(i 0x00100000, i 0, i r1) p.r0'
    StrCmp $0 0 reserve
    System::Call 'kernel32::WaitForSingleObject(p r0, i 60000) i.r1'
    System::Call 'kernel32::CloseHandle(p r0)'
    StrCmp $1 0 reserve prompt
reserve:
    StrCpy $2 120
wait:
    System::Call 'kernel32::CreateMutexW(p 0, i 0, w "dev.wirepilot.desktop-sim") p.r0 ?e'
    Pop $1
    StrCmp $0 0 busy
    IntCmp $1 183 held acquired acquired
held:
    System::Call 'kernel32::CloseHandle(p r0)'
busy:
    Sleep 500
    IntOp $2 $2 - 1
    IntCmp $2 0 prompt prompt wait
prompt:
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION \
        "WirePilot is still running. Quit it from the system tray and try again." IDRETRY retry
    Abort
acquired:
    StrCpy $Instance $0
!macroend

Section "WirePilot"
    !insertmacro WaitForExit
    StrCpy $Stage "$INSTDIR.next"
    ; Always create a fresh staging directory directly in 64-bit Program Files.
    ; Fail on an existing directory, stale rollback or unrecognized installation.
    IfFileExists "$INSTDIR.previous" blocked
    IfFileExists "$INSTDIR" 0 stage
    System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i.r0'
    IntOp $0 $0 & 0x410
    IntCmp $0 16 0 blocked blocked
    ReadRegStr $0 HKLM "${ARP}" "InstallLocation"
    StrCmp $0 "$INSTDIR" 0 blocked
    IfFileExists "$INSTDIR\Uninstall.exe" 0 blocked
stage:
    System::Call 'kernel32::CreateDirectoryW(w "$Stage", p 0) i.r0'
    StrCmp $0 "0" blocked
    ClearErrors
    !insertmacro InstallFiles
    WriteUninstaller "$Stage\Uninstall.exe"
    SetOutPath "$PROGRAMFILES64"
    IfErrors stagefailed
    IfFileExists "$INSTDIR" 0 publish
    StrCpy $2 20
retire:
    ClearErrors
    Rename "$INSTDIR" "$INSTDIR.previous"
    IfErrors 0 publish
    Sleep 250
    IntOp $2 $2 - 1
    IntCmp $2 0 stagefailed stagefailed retire
publish:
    Rename "$Stage" "$INSTDIR"
    IfErrors rollback
    ClearErrors
    SetOutPath "$INSTDIR"
    CreateShortcut "${LINK}" "${APP}"
    WriteRegStr HKLM "${ARP}" "DisplayName" "WirePilot"
    WriteRegStr HKLM "${ARP}" "DisplayVersion" "${VERSION}"
    WriteRegStr HKLM "${ARP}" "Publisher" "WirePilot contributors"
    WriteRegStr HKLM "${ARP}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKLM "${ARP}" "DisplayIcon" "${APP}"
    WriteRegStr HKLM "${ARP}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegDWORD HKLM "${ARP}" "NoModify" 1
    WriteRegDWORD HKLM "${ARP}" "NoRepair" 1
    IfErrors registrationfailed

    ClearErrors
    ExecWait '"${APP}" --installer-migrate' $0
    IfErrors warning
    StrCmp $0 0 cleanup
warning:
    MessageBox MB_ICONEXCLAMATION "WirePilot was installed. Check the sign-in settings in WirePilot before the next login. Setup could not migrate them automatically."
cleanup:
    IfFileExists "$INSTDIR.previous" 0 launch
    StrCpy $Stage "$INSTDIR.previous"
    !insertmacro RemoveFiles
launch:
    System::Call 'kernel32::CloseHandle(p $Instance)'
    StrCmp $Update 1 0 done
    ClearErrors
    ExecWait '"${APP}" --installer-restart' $0
    IfErrors restartfailed
    StrCmp $0 0 done
restartfailed:
    MessageBox MB_ICONEXCLAMATION "Start WirePilot from the Start menu to finish the update."
    Goto done
registrationfailed:
    MessageBox MB_ICONSTOP "WirePilot was copied, but setup could not register the application in Windows."
    Abort
rollback:
    IfFileExists "$INSTDIR.previous" 0 stagefailed
    Rename "$INSTDIR.previous" "$INSTDIR"
stagefailed:
    !insertmacro RemoveFiles
    MessageBox MB_ICONSTOP "Could not install WirePilot. Close applications using the existing files and try again."
    Abort
blocked:
    MessageBox MB_ICONSTOP "Setup found an unexpected existing directory or an incomplete installation in Program Files. No files were replaced."
    Abort
done:
SectionEnd

Section "Uninstall"
    !insertmacro WaitForExit
    ReadRegStr $0 HKLM "${ARP}" "InstallLocation"
    StrCmp $0 "$INSTDIR" 0 unavailable
    System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i.r0'
    IntOp $0 $0 & 0x410
    IntCmp $0 16 0 unavailable unavailable
    ClearErrors
    ExecWait '"${APP}" --installer-remove' $0
    IfErrors unavailable
    StrCmp $0 0 0 unavailable
    SetOutPath "$PROGRAMFILES64"
    StrCpy $Stage "$INSTDIR"
    !insertmacro RemoveFiles
    IfFileExists "${APP}" unavailable
    Delete "${LINK}"
    DeleteRegKey HKLM "${ARP}"
    Goto done
unavailable:
    MessageBox MB_ICONSTOP "Could not safely remove WirePilot. Use the same Windows account that installed it and check the sign-in settings."
    Abort
done:
SectionEnd
