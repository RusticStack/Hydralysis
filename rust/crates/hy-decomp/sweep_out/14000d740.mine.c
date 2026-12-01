
ulonglong FUN_14000d740(int *param_1,longlong *param_2)

{
  ulonglong uVar1;
  
  if (param_1 == (int *)0x0) {
    *(undefined1 *)(param_2 + 6) = 1;
    *(undefined4 *)((longlong)param_2 + 0x2c) = 0x16;
    FUN_1400063ec((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0,param_2);
  }
  else {
    if (((uint)param_1[5] >> 0xc & 1) == 0) {
      FUN_14000a744((longlong)param_1);
      uVar1 = FUN_14000d7bc(param_1,param_2);
      FUN_14000a750((longlong)param_1);
      return uVar1 & 0xffffffff;
    }
    FUN_14000dc3c((undefined8 *)param_1);
  }
  return 0xffffffff;
}

