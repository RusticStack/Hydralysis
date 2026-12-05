
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

INT_PTR FUN_140009958(void)

{
  FARPROC pFVar1;
  INT_PTR IVar2;
  
  if (DAT_14001d000 == (FARPROC)0xffffffffffffffff) {
    return 1;
  }
  pFVar1 = DAT_14001d000;
  if ((DAT_14001d000 == (FARPROC)0x0) &&
     (pFVar1 = FUN_140009748(0,"AreFileApisANSI",(uint *)&DAT_140012978,(uint *)&DAT_14001297c),
     pFVar1 == (FARPROC)0x0)) {
    return 1;
  }
  IVar2 = (*pFVar1)();
  return IVar2;
}

