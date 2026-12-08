
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_140009b90(ushort *param_1,uint param_2)

{
  FARPROC pFVar1;
  
  if (DAT_14001d0a0 == (FARPROC)0xffffffffffffffff) {
LAB_140009bdf:
    FUN_14000bf38(param_1);
  }
  else {
    pFVar1 = DAT_14001d0a0;
    if (DAT_14001d0a0 == (FARPROC)0x0) {
      pFVar1 = FUN_140009748(0x14,"LocaleNameToLCID",(uint *)&DAT_1400129d8,
                             (uint *)"LocaleNameToLCID");
      if (pFVar1 == (FARPROC)0x0) goto LAB_140009bdf;
    }
    (*pFVar1)((ulonglong)param_1,(ulonglong)param_2);
  }
  return;
}

