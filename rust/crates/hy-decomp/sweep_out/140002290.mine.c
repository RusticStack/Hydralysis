
PVOID FUN_140002290(void)

{
  DWORD dwErrCode;
  BOOL BVar1;
  PVOID lpFlsData;
  
  if (DAT_14001a090 != 0xffffffff) {
    dwErrCode = GetLastError();
    lpFlsData = FlsGetValue(DAT_14001a090);
    if (lpFlsData != (PVOID)0xffffffffffffffff) {
      if (lpFlsData != (PVOID)0x0) {
LAB_140002328:
        SetLastError(dwErrCode);
        return lpFlsData;
      }
      BVar1 = FlsSetValue(DAT_14001a090,(PVOID)0xffffffffffffffff);
      if (BVar1 != 0) {
        lpFlsData = _calloc_base(1,0x80);
        if (lpFlsData == (LPVOID)0x0) {
          FlsSetValue(DAT_14001a090,(PVOID)0x0);
          lpFlsData = (LPVOID)0x0;
        }
        else {
          BVar1 = FlsSetValue(DAT_14001a090,lpFlsData);
          if (BVar1 != 0) {
            *(undefined4 *)((longlong)lpFlsData + 0x78) = 0xfffffffe;
            thunk_FUN_1400066f0((LPVOID)0x0);
            goto LAB_140002328;
          }
          FlsSetValue(DAT_14001a090,(PVOID)0x0);
        }
        thunk_FUN_1400066f0(lpFlsData);
      }
    }
    SetLastError(dwErrCode);
  }
                    /* WARNING: Subroutine does not return */
  FUN_1400059d0();
}

