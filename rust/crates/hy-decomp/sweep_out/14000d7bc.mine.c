
undefined4 FUN_14000d7bc(longlong param_1,longlong param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  int iVar3;
  
  if (param_1 == 0) {
    *(undefined *)(param_2 + 0x30) = 1;
    *(undefined4 *)(param_2 + 0x2c) = 0x16;
    FUN_1400063ec(0,0,0,0,0,param_2);
    uVar1 = 0xffffffff;
  }
  else {
    uVar1 = 0xffffffff;
    if ((*(dword *)(param_1 + 0x14) >> 0xd & 1) != 0) {
      uVar1 = FUN_14000a460();
      __acrt_stdio_free_buffer_nolock(param_1);
      uVar2 = FUN_14000ada4(param_1);
      iVar3 = FUN_14000daa8(uVar2,param_2);
      if (iVar3 < 0) {
        uVar1 = 0xffffffff;
      }
      else if (*(longlong *)(param_1 + 0x28) != 0) {
        FUN_1400066f0();
        *(undefined8 *)(param_1 + 0x28) = 0;
      }
    }
    FUN_14000dc3c(param_1);
  }
  return uVar1;
}

