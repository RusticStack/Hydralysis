
void FUN_140002fb0(longlong param_1,longlong *param_2,uint *param_3,byte *param_4)

{
  int iVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  undefined *puVar5;
  longlong *plVar6;
  
  if ((int)*param_3 < 0) {
    plVar6 = param_2;
  }
  else {
    plVar6 = (longlong *)((longlong)(int)param_3[2] + *param_2);
  }
  uVar2 = FUN_140002dd0(param_1,param_2,param_3,param_4);
  if ((int)uVar2 == 1) {
    lVar3 = FUN_1400020d0(*(longlong *)(param_1 + 0x28),(int *)(param_4 + 8));
    iVar1 = *(int *)(param_4 + 0x18);
    if (iVar1 == 0) {
      puVar5 = (undefined *)0x0;
    }
    else {
      lVar4 = FUN_140002b00();
      puVar5 = (undefined *)(lVar4 + iVar1);
    }
    FUN_140004300(plVar6,puVar5,lVar3);
  }
  else if ((int)uVar2 == 2) {
    lVar3 = FUN_1400020d0(*(longlong *)(param_1 + 0x28),(int *)(param_4 + 8));
    iVar1 = *(int *)(param_4 + 0x18);
    if (iVar1 == 0) {
      puVar5 = (undefined *)0x0;
    }
    else {
      lVar4 = FUN_140002b00();
      puVar5 = (undefined *)(lVar4 + iVar1);
    }
    FUN_140004310(plVar6,puVar5,lVar3,1);
  }
  return;
}

