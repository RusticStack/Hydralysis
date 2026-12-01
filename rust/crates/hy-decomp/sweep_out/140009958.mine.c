
INT_PTR FUN_140009958(void)

{
  FARPROC UNRECOVERED_JUMPTABLE;
  INT_PTR IVar1;
  
  if (DAT_14001d000 == (FARPROC)0xffffffffffffffff) {
    return 1;
  }
  UNRECOVERED_JUMPTABLE = DAT_14001d000;
  if ((DAT_14001d000 == (FARPROC)0x0) &&
     (UNRECOVERED_JUMPTABLE =
           FUN_140009748(0,"AreFileApisANSI",(uint *)&DAT_140012978,(uint *)&DAT_14001297c),
     UNRECOVERED_JUMPTABLE == (FARPROC)0x0)) {
    return 1;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000e240. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  IVar1 = (*UNRECOVERED_JUMPTABLE)();
  return IVar1;
}

