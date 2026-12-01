
undefined8 FUN_14000d000(longlong param_1,longlong param_2,ulonglong param_3)

{
  __acrt_ptd *p_Var1;
  
  if (((param_1 == 0) || (param_2 == 0)) || (0x7fffffff < param_3)) {
    p_Var1 = FUN_14000664c();
    *(undefined4 *)p_Var1 = 0x16;
    FUN_1400064a4();
  }
  return 0x7fffffff;
}

