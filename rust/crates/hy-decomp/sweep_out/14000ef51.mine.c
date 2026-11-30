
void FUN_14000ef51(undefined8 param_1,longlong param_2)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  
  FUN_140002a80(*(undefined8 *)(param_2 + 0x30));
  if ((((*(int *)(param_2 + 0x20) == 0) &&
       (piVar1 = *(int **)(param_2 + 0xd8), *piVar1 == -0x1f928c9d)) && (piVar1[6] == 4)) &&
     (((piVar1[8] == 0x19930520 || (piVar1[8] == 0x19930521)) || (piVar1[8] == 0x19930522)))) {
    iVar2 = FUN_140002090(*(undefined8 *)(piVar1 + 10));
    if (iVar2 != 0) {
      __DestructExceptionObject(piVar1,1);
    }
  }
  lVar3 = FUN_140002290();
  *(undefined8 *)(lVar3 + 0x20) = *(undefined8 *)(param_2 + 0x70);
  lVar3 = FUN_140002290();
  *(undefined8 *)(lVar3 + 0x28) = *(undefined8 *)(param_2 + 0x78);
  return;
}

