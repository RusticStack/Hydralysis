
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined8 FUN_1400058c4(void)

{
  char cVar1;
  undefined8 uVar2;
  undefined **ppuVar3;
  bool bVar4;
  
  ppuVar3 = &PTR_LAB_1400113c0;
  do {
    if (((code *)*ppuVar3 != (code *)0x0) && (cVar1 = (*(code *)*ppuVar3)(), cVar1 == '\0')) break;
    ppuVar3 = ppuVar3 + 2;
  } while (ppuVar3 != (undefined **)&DAT_1400114c0);
  if (ppuVar3 == (undefined **)&DAT_1400114c0) {
    uVar2 = 1;
  }
  else {
    if (ppuVar3 != &PTR_LAB_1400113c0) {
      ppuVar3 = ppuVar3 + -1;
      do {
        if ((ppuVar3[-1] != (undefined *)0x0) && ((code *)*ppuVar3 != (code *)0x0)) {
          (*(code *)*ppuVar3)(0);
        }
        bVar4 = ppuVar3 != (undefined **)0x1400113c8;
        ppuVar3 = ppuVar3 + -2;
      } while (bVar4);
    }
    uVar2 = 0;
  }
  return uVar2;
}

