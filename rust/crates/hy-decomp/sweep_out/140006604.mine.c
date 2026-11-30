
void FUN_140006604(undefined4 param_1,longlong param_2)

{
  undefined4 uVar1;
  
  *(undefined *)(param_2 + 0x38) = 1;
  *(undefined4 *)(param_2 + 0x34) = param_1;
  uVar1 = FUN_14000650c();
  *(undefined4 *)(param_2 + 0x2c) = uVar1;
  *(undefined *)(param_2 + 0x30) = 1;
  return;
}

