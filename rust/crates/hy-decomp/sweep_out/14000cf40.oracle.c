
byte FUN_14000cf40(uint param_1)

{
  __acrt_ptd *p_Var1;
  
  if (param_1 == 0xfffffffe) {
    p_Var1 = FUN_14000664c();
    *(undefined4 *)p_Var1 = 9;
  }
  else {
    if ((-1 < (int)param_1) && (param_1 < DAT_14001b460)) {
      return *(byte *)((&DAT_14001b060)[(ulonglong)(longlong)(int)param_1 >> 6] + 0x38 +
                      (ulonglong)(param_1 & 0x3f) * 0x48) & 0x40;
    }
    p_Var1 = FUN_14000664c();
    *(undefined4 *)p_Var1 = 9;
    FUN_1400064a4();
  }
  return 0;
}

