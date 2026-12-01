
__acrt_ptd * FUN_140005fc0(void)

{
  DWORD dwErrCode;
  __acrt_ptd *p_Var1;
  __acrt_ptd *p_Var2;
  
  p_Var2 = (__acrt_ptd *)0x0;
  if (DAT_14001add0 == '\0') {
    dwErrCode = GetLastError();
    if (DAT_14001a0b0 == 0xffffffff) {
      p_Var1 = (__acrt_ptd *)0x0;
    }
    else {
      p_Var1 = FlsGetValue(DAT_14001a0b0);
    }
    if (p_Var1 != (__acrt_ptd *)0xffffffffffffffff) {
      if (p_Var1 == (__acrt_ptd *)0x0) {
        p_Var1 = FUN_140005e40();
      }
      p_Var2 = p_Var1;
    }
    SetLastError(dwErrCode);
  }
  else {
    if (DAT_14001a0b0 == 0xffffffff) {
      p_Var1 = (__acrt_ptd *)0x0;
    }
    else {
      p_Var1 = (__acrt_ptd *)FUN_140009a80();
    }
    if (p_Var1 != (__acrt_ptd *)0xffffffffffffffff) {
      if (p_Var1 == (__acrt_ptd *)0x0) {
        p_Var1 = FUN_140005e40();
      }
      p_Var2 = p_Var1;
    }
  }
  return p_Var2;
}

