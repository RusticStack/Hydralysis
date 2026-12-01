
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined8 FUN_1400058d8(bool param_1)

{
  int iVar1;
  undefined8 in_RAX;
  undefined4 extraout_var;
  undefined8 uVar2;
  undefined **ppuVar3;
  
  if (param_1) {
    if (DAT_14001b568 != 0) {
      iVar1 = common_flush_all(true);
      in_RAX = CONCAT44(extraout_var,iVar1);
    }
    return CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
  }
  ppuVar3 = (undefined **)&DAT_1400114c0;
  do {
    uVar2 = 0;
    if ((code *)ppuVar3[-1] != (code *)0x0) {
      uVar2 = (*(code *)ppuVar3[-1])(0);
    }
    ppuVar3 = ppuVar3 + -2;
  } while (ppuVar3 != &PTR_LAB_1400113c0);
  return CONCAT71((int7)((ulonglong)uVar2 >> 8),1);
}

