!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr HKCU "Software\Classes\wpmmcc" "" "URL:wpmmcc-dev Protocol"
  WriteRegStr HKCU "Software\Classes\wpmmcc" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\wpmmcc\DefaultIcon" "" "$INSTDIR\${MAINBINARYNAME}.exe,0"
  WriteRegStr HKCU "Software\Classes\wpmmcc\shell\open\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'

  WriteRegStr HKCU "Software\Classes\wpmmcc-dev" "" "URL:wpmmcc-dev Protocol"
  WriteRegStr HKCU "Software\Classes\wpmmcc-dev" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\wpmmcc-dev\DefaultIcon" "" "$INSTDIR\${MAINBINARYNAME}.exe,0"
  WriteRegStr HKCU "Software\Classes\wpmmcc-dev\shell\open\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'
!macroend

; T5-10 (REQ-36): Stop Owner & run unified preview/cleanup helper BEFORE deleting registry/files.
; Preserves user projects (~/wpmmcc-projects), backups/profile (~/.wpmmcc-dev), containers,
; volumes, shared WebView2 Runtime, and external tools. Aborts if Owner is busy!
!macro NSIS_HOOK_PREUNINSTALL
  IfFileExists "$INSTDIR\wpmmcc-dev.exe" 0 +6
    nsExec::ExecToStack '"$INSTDIR\wpmmcc-dev.exe" owner stop'
    Pop $0
    Pop $1
    StrCmp $0 "0" +3 0
      MessageBox MB_OK|MB_ICONEXCLAMATION "wpmmcc-dev background Owner is still busy or running active tasks. Please finish/cancel tasks and stop Owner before uninstalling. No files have been deleted."
      Abort

  DeleteRegKey HKCU "Software\Classes\wpmmcc"
  DeleteRegKey HKCU "Software\Classes\wpmmcc-dev"
!macroend
