
uint FUN_140005360(uint param_1)

{
  uint uVar1;
  __acrt_ptd *p_Var2;
  
  if (param_1 < 2) {
    LOCK();
    UNLOCK();
    uVar1 = DAT_14001ad94;
    DAT_14001ad94 = param_1;
  }
  else {
    p_Var2 = FUN_14000664c();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_1400064a4();
    uVar1 = 0xffffffff;
  }
  return uVar1;
}

