
undefined8 FUN_1400058c4(void)

{
  char cVar1;
  undefined8 uVar2;
  longlong *plVar3;
  bool bVar4;
  
  plVar3 = (longlong *)0x1400113c0;
  do {
    if ((*plVar3 != 0) && (cVar1 = _guard_dispatch_icall(), cVar1 == 0)) break;
    plVar3 = plVar3 + 2;
  } while (plVar3 != (longlong *)0x1400114c0);
  if (plVar3 == (longlong *)0x1400114c0) {
    uVar2 = 1;
  }
  else {
    if (plVar3 != (longlong *)0x1400113c0) {
      plVar3 = plVar3 + -1;
      do {
        if ((plVar3[-1] != 0) && (*plVar3 != 0)) {
          _guard_dispatch_icall(0);
        }
        bVar4 = plVar3 != (longlong *)0x1400113c8;
        plVar3 = plVar3 + -2;
      } while (bVar4);
    }
    uVar2 = 0;
  }
  return uVar2;
}

