
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_140009a9c(ushort *param_1,uint param_2,LPCWSTR param_3,uint param_4,LPWSTR param_5,
                  int param_6,undefined8 param_7,undefined8 param_8,undefined8 param_9)

{
  LCID Locale;
  FARPROC pFVar1;
  
  if (DAT_14001d090 == (FARPROC)0xffffffffffffffff) {
LAB_140009b47:
    Locale = FUN_140009b90(param_1,0);
    LCMapStringW(Locale,param_2,param_3,param_4,param_5,param_6);
  }
  else {
    pFVar1 = DAT_14001d090;
    if (DAT_14001d090 == (FARPROC)0x0) {
      pFVar1 = FUN_140009748(0x12,"LCMapStringEx",(uint *)&DAT_1400129c0,(uint *)"LCMapStringEx");
      if (pFVar1 == (FARPROC)0x0) goto LAB_140009b47;
    }
    (*pFVar1)((ulonglong)param_1,(ulonglong)param_2,(ulonglong)param_3,(ulonglong)param_4,param_5,
              param_6,param_7,param_8,param_9);
  }
  return;
}

