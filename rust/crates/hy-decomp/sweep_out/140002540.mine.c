
bool FUN_140002540(undefined8 param_1,longlong param_2)

{
  int iVar1;
  longlong lVar2;
  dword dVar3;
  qword qVar4;
  
  iVar1 = FUN_140002cf0(param_2,param_1);
  dVar3 = *(dword *)(param_2 + 0xc);
  qVar4 = (qword)dVar3;
  do {
    if (dVar3 == 0) {
      lVar2 = 0;
      break;
    }
    dVar3 = (int)qVar4 - 1;
    qVar4 = (qword)dVar3;
    lVar2 = FUN_140002290();
    lVar2 = (longlong)*(int *)(param_2 + 0x10) + *(longlong *)(lVar2 + 0x60) + qVar4 * 0x14;
  } while ((iVar1 <= *(int *)(lVar2 + 4)) || (*(int *)(lVar2 + 8) < iVar1));
  return lVar2 != 0;
}

