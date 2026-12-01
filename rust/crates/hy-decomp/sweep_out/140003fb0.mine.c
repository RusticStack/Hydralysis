
void FUN_140003fb0(longlong *param_1,ulonglong *param_2,longlong param_3,int param_4)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  PVOID pvVar4;
  longlong lVar5;
  longlong lVar6;
  
  uVar3 = FUN_140002ae0();
  iVar2 = FUN_140002be0(param_1,param_2,param_3);
  pvVar4 = FUN_140002290();
  *(int *)((longlong)pvVar4 + 0x30) = *(int *)((longlong)pvVar4 + 0x30) + 1;
  while ((iVar2 != -1 && (param_4 < iVar2))) {
    if ((iVar2 < 0) || (*(int *)(param_3 + 4) <= iVar2)) {
                    /* WARNING: Subroutine does not return */
      FUN_1400059d0();
    }
    lVar5 = FUN_140002ae0();
    lVar6 = (longlong)iVar2 * 8;
    iVar2 = *(int *)(*(int *)(param_3 + 8) + lVar6 + lVar5);
    iVar1 = *(int *)(param_3 + 8);
    lVar5 = FUN_140002ae0();
    if (*(int *)(lVar5 + iVar1 + 4 + lVar6) != 0) {
      iVar1 = *(int *)(param_3 + 8);
      lVar5 = FUN_140002ae0();
      iVar1 = *(int *)(lVar5 + iVar1 + 4 + lVar6);
      lVar5 = FUN_140002ae0();
      if (lVar5 + iVar1 != 0) {
        FUN_140002ca0(param_1,param_2,param_3,iVar2);
        iVar1 = *(int *)(param_3 + 8);
        lVar5 = FUN_140002ae0();
        if (*(int *)(lVar5 + iVar1 + 4 + lVar6) != 0) {
          FUN_140002ae0();
          FUN_140002ae0();
        }
        _CallSettingFrame();
        FUN_140002b20(uVar3);
      }
    }
  }
  pvVar4 = FUN_140002290();
  if (0 < *(int *)((longlong)pvVar4 + 0x30)) {
    pvVar4 = FUN_140002290();
    *(int *)((longlong)pvVar4 + 0x30) = *(int *)((longlong)pvVar4 + 0x30) + -1;
  }
  if ((iVar2 != -1) && (param_4 < iVar2)) {
                    /* WARNING: Subroutine does not return */
    FUN_1400059d0();
  }
  *(int *)((longlong)*(int *)(param_3 + 0x1c) + *param_1) = iVar2;
  return;
}

