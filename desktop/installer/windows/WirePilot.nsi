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

; NSIS matches the user's Windows UI language before .onInit in both
; binaries. The first language is the fallback for unsupported locales.
LoadLanguageFile "${NSISDIR}\Contrib\Language files\English.nlf"
LoadLanguageFile "${NSISDIR}\Contrib\Language files\Russian.nlf"
VIProductVersion "${VERSION}.0"
!macro VersionKeys Language Description
    VIAddVersionKey /LANG=${Language} "ProductName" "WirePilot"
    VIAddVersionKey /LANG=${Language} "FileDescription" "${Description}"
    VIAddVersionKey /LANG=${Language} "FileVersion" "${VERSION}"
    VIAddVersionKey /LANG=${Language} "LegalCopyright" "WirePilot contributors"
!macroend
!insertmacro VersionKeys ${LANG_ENGLISH} "WirePilot setup"
!insertmacro VersionKeys ${LANG_RUSSIAN} "Установка WirePilot"

LangString RequiresX64 ${LANG_ENGLISH} "WirePilot requires 64-bit Windows."
LangString RequiresX64 ${LANG_RUSSIAN} "Для WirePilot нужна 64-разрядная версия Windows."
LangString ConfirmSetup ${LANG_ENGLISH} "Install WirePilot ${VERSION} for all users?$\r$\n$\r$\nSetup preserves your existing sign-in choice, including an elevated sign-in task. It will not enable startup if disabled.$\r$\n$\r$\nQuit WirePilot from the system tray before continuing. This can disconnect the VPN."
LangString ConfirmSetup ${LANG_RUSSIAN} "Установить WirePilot ${VERSION} для всех пользователей?$\r$\n$\r$\nУстановщик сохранит настройки запуска при входе в Windows, включая задание с правами администратора. Если автозапуск выключен, он останется выключенным.$\r$\n$\r$\nПеред продолжением заверши WirePilot через меню в трее. При этом VPN может отключиться."
LangString ConfirmRemoval ${LANG_ENGLISH} "Uninstall WirePilot and remove this version's sign-in registration for the current user? Settings and protected copies will be kept. Quit WirePilot from the tray first."
LangString ConfirmRemoval ${LANG_RUSSIAN} "Удалить WirePilot и отключить автозапуск этой версии для текущего пользователя? Настройки и защищённые копии профилей сохранятся. Сначала заверши WirePilot через меню в трее."
LangString StillRunning ${LANG_ENGLISH} "WirePilot is still running. Quit it from the system tray and try again."
LangString StillRunning ${LANG_RUSSIAN} "WirePilot всё ещё работает. Заверши его через меню в трее и повтори попытку."
LangString MigrationWarning ${LANG_ENGLISH} "WirePilot was installed. Check the sign-in settings in WirePilot before the next login. Setup could not migrate them automatically."
LangString MigrationWarning ${LANG_RUSSIAN} "WirePilot установлен. Не удалось перенести настройки автозапуска. Проверь их в WirePilot перед следующим входом в Windows."
LangString RestartManually ${LANG_ENGLISH} "Start WirePilot from the Start menu to finish the update."
LangString RestartManually ${LANG_RUSSIAN} "Чтобы завершить обновление, запусти WirePilot из меню «Пуск»."
LangString RegistrationFailed ${LANG_ENGLISH} "WirePilot was copied, but setup could not register the application in Windows."
LangString RegistrationFailed ${LANG_RUSSIAN} "Файлы WirePilot скопированы. Установщику не удалось зарегистрировать приложение в Windows."
LangString SetupFailed ${LANG_ENGLISH} "Could not install WirePilot. Close applications using the existing files and try again."
LangString SetupFailed ${LANG_RUSSIAN} "Не удалось установить WirePilot. Закрой приложения, которые используют файлы предыдущей версии, и повтори попытку."
LangString SetupBlocked ${LANG_ENGLISH} "Setup found an unexpected existing directory or an incomplete installation in Program Files. No files were replaced."
LangString SetupBlocked ${LANG_RUSSIAN} "В Program Files найдена неизвестная папка или незавершённая установка. Файлы не заменены."
LangString RemovalFailed ${LANG_ENGLISH} "Could not safely remove WirePilot. Use the same Windows account that installed it and check the sign-in settings."
LangString RemovalFailed ${LANG_RUSSIAN} "Не удалось безопасно удалить WirePilot. Войди в Windows под той же учётной записью, с которой установил WirePilot, и проверь настройки автозапуска."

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
        MessageBox MB_ICONSTOP "$(RequiresX64)"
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
        "$(ConfirmSetup)" IDOK +2
    Abort
FunctionEnd

Function un.onInit
    !insertmacro Initialize
    MessageBox MB_OKCANCEL|MB_ICONQUESTION \
        "$(ConfirmRemoval)" IDOK +2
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
        "$(StillRunning)" IDRETRY retry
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
    MessageBox MB_ICONEXCLAMATION "$(MigrationWarning)"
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
    MessageBox MB_ICONEXCLAMATION "$(RestartManually)"
    Goto done
registrationfailed:
    MessageBox MB_ICONSTOP "$(RegistrationFailed)"
    Abort
rollback:
    IfFileExists "$INSTDIR.previous" 0 stagefailed
    Rename "$INSTDIR.previous" "$INSTDIR"
stagefailed:
    !insertmacro RemoveFiles
    MessageBox MB_ICONSTOP "$(SetupFailed)"
    Abort
blocked:
    MessageBox MB_ICONSTOP "$(SetupBlocked)"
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
    MessageBox MB_ICONSTOP "$(RemovalFailed)"
    Abort
done:
SectionEnd
