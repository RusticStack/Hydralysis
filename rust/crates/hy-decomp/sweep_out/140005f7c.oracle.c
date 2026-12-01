
void FUN_140005f7c(void)

{
  PVOID pvVar1;
  __acrt_ptd *p_Var2;
  
  if (DAT_14001a0b0 == 0xffffffff) {
    pvVar1 = (PVOID)0x0;
  }
  else {
    pvVar1 = FlsGetValue(DAT_14001a0b0);
  }
  if (pvVar1 == (PVOID)0xffffffffffffffff) {
LAB_140005fb8:
                    /* WARNING: Subroutine does not return */
    FUN_1400059d0();
  }
  if (pvVar1 == (PVOID)0x0) {
    p_Var2 = FUN_140005e40();
    if (p_Var2 == (__acrt_ptd *)0x0) goto LAB_140005fb8;
  }
  return;
}

