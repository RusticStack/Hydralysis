
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_1400015a0(uint param_1)

{
  code *pcVar1;
  bool bVar2;
  ulonglong in_RAX;
  undefined7 extraout_var;
  undefined8 uVar3;
  
  if (DAT_14001aad1 == '\0') {
    if (1 < param_1) {
      FUN_140001920(5);
      pcVar1 = (code *)swi(3);
      uVar3 = (*pcVar1)();
      return uVar3;
    }
    bVar2 = FUN_140001d60();
    in_RAX = CONCAT71(extraout_var,bVar2);
    if (((int)in_RAX == 0) || (param_1 != 0)) {
      DAT_14001aad8 = 0xffffffffffffffff;
      uRam000000014001aae0 = 0xffffffffffffffff;
      _DAT_14001aae8 = 0xffffffffffffffff;
      _DAT_14001aaf0 = 0xffffffffffffffff;
      uRam000000014001aaf8 = 0xffffffffffffffff;
      _DAT_14001ab00 = 0xffffffffffffffff;
    }
    else {
      in_RAX = _initialize_onexit_table(&DAT_14001aad8);
      if ((int)in_RAX != 0) {
LAB_1400015e3:
        return in_RAX & 0xffffffffffffff00;
      }
      in_RAX = _initialize_onexit_table((longlong *)&DAT_14001aaf0);
      if ((int)in_RAX != 0) goto LAB_1400015e3;
    }
    DAT_14001aad1 = '\x01';
  }
  return CONCAT71((int7)(in_RAX >> 8),1);
}

