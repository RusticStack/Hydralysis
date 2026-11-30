
void FUN_140002b60(longlong param_1,undefined8 param_2,undefined8 param_3,longlong param_4)

{
  undefined8 uVar1;
  longlong lVar2;
  undefined8 auStackX_8 [4];
  
  uVar1 = *(undefined8 *)(param_4 + 8);
  auStackX_8[0] = param_2;
  lVar2 = FUN_140002290();
  *(undefined8 *)(lVar2 + 0x60) = uVar1;
  uVar1 = *(undefined8 *)(param_1 + 0x38);
  lVar2 = FUN_140002290();
  *(undefined8 *)(lVar2 + 0x68) = uVar1;
  lVar2 = FUN_140002290();
  FUN_140003be0(param_1,auStackX_8,param_3,param_4,
                (qword)**(dword **)(param_4 + 0x38) + *(longlong *)(lVar2 + 0x60),0,0,0);
  return;
}

