
undefined8 FUN_14000a5c8(void)

{
  longlong lVar1;
  longlong lVar2;
  undefined4 *puVar3;
  longlong lVar4;
  undefined1 *puVar5;
  
  lVar1 = 0;
  lVar4 = 3;
  if (DAT_14001b560 == 0) {
    DAT_14001b560 = 0x200;
  }
  else if (DAT_14001b560 < 3) {
    DAT_14001b560 = 3;
  }
  DAT_14001b568 = _calloc_base((longlong)DAT_14001b560,8);
  FUN_1400066f0((LPVOID)0x0);
  if (DAT_14001b568 == (LPVOID)0x0) {
    DAT_14001b560 = 3;
    DAT_14001b568 = _calloc_base(3,8);
    FUN_1400066f0((LPVOID)0x0);
    if (DAT_14001b568 == (LPVOID)0x0) {
      return 0xffffffff;
    }
  }
  lVar2 = 0;
  puVar3 = &DAT_14001a848;
  puVar5 = &DAT_14001a830;
  do {
    InitializeCriticalSectionEx((LPCRITICAL_SECTION)(puVar5 + 0x30),4000,0);
    *(undefined1 **)(lVar1 + (longlong)DAT_14001b568) = puVar5;
    if (*(longlong *)((&DAT_14001b060)[lVar2 >> 6] + 0x28 + (ulonglong)((uint)lVar2 & 0x3f) * 0x48)
        + 2U < 3) {
      *puVar3 = 0xfffffffe;
    }
    lVar2 = lVar2 + 1;
    puVar5 = puVar5 + 0x58;
    lVar1 = lVar1 + 8;
    puVar3 = puVar3 + 0x16;
    lVar4 = lVar4 + -1;
  } while (lVar4 != 0);
  return 0;
}

