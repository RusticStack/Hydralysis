
undefined4 FUN_14000d740(longlong param_1,longlong param_2)

{
  undefined4 uVar1;
  
  if (param_1 == 0) {
    *(undefined *)(param_2 + 0x30) = 1;
    *(undefined4 *)(param_2 + 0x2c) = 0x16;
    FUN_1400063ec(0,0,0,0,0,param_2);
  }
  else {
    if ((*(dword *)(param_1 + 0x14) >> 0xc & 1) == 0) {
      FUN_14000a744();
      uVar1 = FUN_14000d7bc(param_1,param_2);
      FUN_14000a750(param_1);
      return uVar1;
    }
    FUN_14000dc3c();
  }
  return 0xffffffff;
}

