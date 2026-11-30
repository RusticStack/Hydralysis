
undefined4 FUN_14000f033(undefined8 *param_1,longlong param_2)

{
  int iVar1;
  
  *(undefined8 **)(param_2 + 0x28) = param_1;
  iVar1 = *(int *)*param_1;
  *(int *)(param_2 + 0x24) = iVar1;
  *(dword *)(param_2 + 0x20) = (dword)(iVar1 == -0x1f928c9d);
  return *(undefined4 *)(param_2 + 0x20);
}

