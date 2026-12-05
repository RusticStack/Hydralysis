
undefined1 FUN_1400024a0(void)

{
  uint uVar1;
  ulonglong uVar2;
  
  uVar2 = (ulonglong)DAT_14001abf8;
  uVar1 = DAT_14001abf8;
  while (uVar1 != 0) {
    uVar1 = (int)uVar2 - 1;
    uVar2 = (ulonglong)uVar1;
    DeleteCriticalSection((LPCRITICAL_SECTION)(&DAT_14001abd0 + uVar2 * 0x28));
    DAT_14001abf8 = DAT_14001abf8 - 1;
  }
  return 1;
}

