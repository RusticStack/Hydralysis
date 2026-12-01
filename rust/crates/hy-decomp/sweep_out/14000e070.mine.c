
undefined8 FUN_14000e070(int *param_1,longlong param_2,ULONG_PTR param_3,ulonglong *param_4)

{
  ulonglong uVar1;
  PVOID pvVar2;
  undefined8 uVar3;
  longlong alStackX_8 [4];
  
  uVar1 = param_4[7];
  FUN_14000de50(param_2,(longlong)param_4);
  if ((*(uint *)(uVar1 + 4) & ((*(byte *)(param_1 + 1) & 0x66) != 0) + 1) == 0) {
    return 1;
  }
  uVar1 = param_4[1];
  alStackX_8[0] = param_2;
  pvVar2 = FUN_140002290();
  *(ulonglong *)((longlong)pvVar2 + 0x60) = uVar1;
  uVar3 = *(undefined8 *)(param_1 + 0xe);
  pvVar2 = FUN_140002290();
  *(undefined8 *)((longlong)pvVar2 + 0x68) = uVar3;
  pvVar2 = FUN_140002290();
  uVar3 = FUN_140003be0(param_1,alStackX_8,param_3,param_4,
                        (uint *)((ulonglong)*(uint *)param_4[7] +
                                *(longlong *)((longlong)pvVar2 + 0x60)),0,0,0);
  return uVar3;
}

