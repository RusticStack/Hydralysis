
undefined4
FUN_14000da30(undefined8 param_1,undefined4 *param_2,undefined8 *param_3,undefined4 *param_4)

{
  longlong lVar1;
  undefined4 uVar2;
  
  FUN_140008a04(*param_2);
  lVar1 = param_3[1];
  if ((*(byte *)(*(longlong *)(((longlong)(int)*(dword *)*param_3 >> 6) * 8 + 0x14001b060) + 0x38 +
                (qword)(*(dword *)*param_3 & 0x3f) * 0x48) & 1) == 0) {
    *(undefined *)(lVar1 + 0x30) = 1;
    *(undefined4 *)(lVar1 + 0x2c) = 9;
    uVar2 = 0xffffffff;
  }
  else {
    uVar2 = FUN_14000db6c();
  }
  FUN_140008a2c(*param_4);
  return uVar2;
}

