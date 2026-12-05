
ulonglong FUN_1400060ac(void)

{
  undefined4 uVar1;
  undefined4 extraout_var;
  ulonglong uVar2;
  __acrt_ptd *p_Var3;
  undefined4 extraout_var_00;
  
  DAT_14001add0 = FUN_140009c24();
  DAT_14001a0b0 = FlsAlloc(FUN_140005d28);
  uVar2 = CONCAT44(extraout_var,DAT_14001a0b0);
  if (DAT_14001a0b0 != 0xffffffff) {
    p_Var3 = FUN_140005fc0();
    if (p_Var3 != (__acrt_ptd *)0x0) {
      return CONCAT71((int7)((ulonglong)p_Var3 >> 8),1);
    }
    uVar1 = FUN_1400060f0();
    uVar2 = CONCAT44(extraout_var_00,uVar1);
  }
  return uVar2 & 0xffffffffffffff00;
}

