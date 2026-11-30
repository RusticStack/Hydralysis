
void FUN_140005ab0(longlong param_1)

{
  longlong lVar1;
  
  lVar1 = FUN_140005a40();
  *(undefined8 *)(param_1 + 0x18) = *(undefined8 *)(lVar1 + 0x90);
  *(undefined8 *)(param_1 + 0x20) = *(undefined8 *)(lVar1 + 0x88);
  FUN_14000a790(lVar1,(undefined8 *)(param_1 + 0x18),*(undefined8 *)(param_1 + 8));
  FUN_14000a7fc(lVar1,param_1 + 0x20,*(undefined8 *)(param_1 + 8));
  if ((*(dword *)(lVar1 + 0x3a8) & 2) == 0) {
    *(dword *)(lVar1 + 0x3a8) = *(dword *)(lVar1 + 0x3a8) | 2;
    *(undefined *)(param_1 + 0x28) = 2;
  }
  return;
}

