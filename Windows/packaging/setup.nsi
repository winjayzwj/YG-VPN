Unicode true
ManifestDPIAware true
RequestExecutionLevel admin
CRCCheck force
SetCompressor /SOLID lzma
SetCompressorDictSize 16
SetOverwrite off
AllowSkipFiles off
Name "YG VPN"
Caption "YG VPN ${VERSION} (${ARCH})"
OutFile "${OUTPUT}"
Icon "YG-VPN.ico"
VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1033 "ProductName" "YG VPN"
VIAddVersionKey /LANG=1033 "FileDescription" "YG VPN offline setup (${ARCH})"
VIAddVersionKey /LANG=1033 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1033 "LegalCopyright" "YG VPN contributors"
!include x64.nsh
Page instfiles
ShowInstDetails show
AutoCloseWindow false
Var Work
Var PS
Section
  !if "${ARCH}" == "amd64"
    ${IfNot} ${IsNativeAMD64}
  !else
    ${IfNot} ${IsNativeARM64}
  !endif
      SetErrorLevel 1633
      Abort "This installer targets a different Windows CPU architecture."
  ${EndIf}

  ; Create a NEW directory under the machine Program Files known path.
  ; An existing file, directory, junction or /D= override is never adopted.
  System::Call 'kernel32::GetCurrentProcessId() i.r0'
  System::Call 'kernel32::GetTickCount() i.r1'
  StrCpy $Work "$PROGRAMFILES64\YG VPN Setup.$0.$1"
  System::Call 'advapi32::ConvertStringSecurityDescriptorToSecurityDescriptorW(w "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)",i 1,*p.r2,p 0)i.r3'
  StrCmp $3 0 fail
  System::Call '*(i 12,p r2,i 0)p.r4'
  System::Call 'kernel32::CreateDirectoryW(w "$Work",p r4)i.r3'
  System::Free $4
  System::Call 'kernel32::LocalFree(p r2)'
  StrCmp $3 0 fail

  ClearErrors
  SetOutPath "$Work\payload"
  IfErrors fail
  File /r "${PAYLOAD}/*"
  IfErrors fail
  ; The x86 bootstrap must launch native 64-bit Windows PowerShell.
  StrCpy $PS "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  SetOutPath "$SYSDIR"
  System::Call 'kernel32::SetEnvironmentVariableW(w "PSModulePath",w "$WINDIR\System32\WindowsPowerShell\v1.0\Modules")'
  IfSilent quiet interactive
  quiet:
    StrCpy $0 " -Quiet"
    Goto run
  interactive:
    StrCpy $0 ""
  run:
    ClearErrors
    ExecWait '"$PS" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$Work\payload\maintenance.ps1" -InstallVersion "${VERSION}"$0' $1
    IfErrors fail
    StrCmp $1 0 installed
    SetErrorLevel $1
    Abort "Installation stopped. See the setup error or the protected setup directory."
  fail:
    SetOutPath "$PROGRAMFILES64"
    StrCmp $Work "" +2
    RMDir /r "$Work"
    SetErrorLevel 1603
    Abort "Could not create or populate a protected installation directory."
  installed:
    SetOutPath "$PROGRAMFILES64"
    RMDir "$Work"
    DetailPrint "Installed YG VPN in $PROGRAMFILES64\YG VPN."
SectionEnd
