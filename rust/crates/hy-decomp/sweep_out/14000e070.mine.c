
undefined8 FUN_14000e070(longlong param_1,undefined8 param_2,undefined8 param_3,longlong param_4)

{
  longlong lVar1;
  undefined8 uVar2;
  undefined8 auStackX_8 [4];
  
  lVar1 = *(longlong *)(param_4 + 0x38);
  FUN_14000de50(param_2,param_4,lVar1 + 4);
  if ((*(dword *)(lVar1 + 4) & ((*(byte *)(param_1 + 4) & 0x66) != 0) + 1) == 0) {
    return 1;
  }
  uVar2 = *(undefined8 *)(param_4 + 8);
  auStackX_8[0] = param_2;
  lVar1 = FUN_140002290();
  *(undefined8 *)(lVar1 + 0x60) = uVar2;
  uVar2 = *(undefined8 *)(param_1 + 0x38);
  lVar1 = FUN_140002290();
  *(undefined8 *)(lVar1 + 0x68) = uVar2;
  lVar1 = FUN_140002290();
  uVar2 = FUN_140003be0(param_1,auStackX_8,param_3,param_4,
                        (qword)**(dword **)(param_4 + 0x38) + *(longlong *)(lVar1 + 0x60),0,0,0);
  return uVar2;
}

