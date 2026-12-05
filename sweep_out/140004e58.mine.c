
undefined8 thunk_FUN_140004aa4(void)

{
  undefined8 uVar1;
  char *pcVar2;
  undefined8 *puVar3;
  
  uVar1 = 0;
  if (DAT_14001ad28 == (undefined8 *)0x0) {
    __acrt_initialize_multibyte();
    pcVar2 = FUN_1400081f0();
    if (pcVar2 == (char *)0x0) {
      FUN_1400066f0((LPVOID)0x0);
      uVar1 = 0xffffffff;
    }
    else {
      puVar3 = FUN_140004b18(pcVar2);
      if (puVar3 == (undefined8 *)0x0) {
        uVar1 = 0xffffffff;
      }
      else {
        DAT_14001ad28 = puVar3;
        DAT_14001ad40 = puVar3;
      }
      FUN_1400066f0((LPVOID)0x0);
      FUN_1400066f0(pcVar2);
    }
  }
  else {
    uVar1 = 0;
  }
  return uVar1;
}

