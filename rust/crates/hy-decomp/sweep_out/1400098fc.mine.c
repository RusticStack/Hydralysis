
INT_PTR FUN_1400098fc(undefined8 param_1)

{
  FARPROC UNRECOVERED_JUMPTABLE;
  INT_PTR IVar1;
  
  if (DAT_14001d0d0 == (FARPROC)0xffffffffffffffff) {
    return 0xc0000225;
  }
  UNRECOVERED_JUMPTABLE = DAT_14001d0d0;
  if ((DAT_14001d0d0 == (FARPROC)0x0) &&
     (UNRECOVERED_JUMPTABLE =
           FUN_140009748(0x1a,"AppPolicyGetProcessTerminationMethod",(uint *)&DAT_1400129f4,
                         (uint *)"AppPolicyGetProcessTerminationMethod"),
     UNRECOVERED_JUMPTABLE == (FARPROC)0x0)) {
    return 0xc0000225;
  }
                    /* WARNING: Could not recover jumptable at 0x00014000e240. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  IVar1 = (*UNRECOVERED_JUMPTABLE)();
  return IVar1;
}

