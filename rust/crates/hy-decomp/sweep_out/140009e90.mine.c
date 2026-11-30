
bool FUN_140009e90(undefined8 param_1)

{
  int iVar1;
  longlong lVar2;
  bool bVar3;
  
  lVar2 = FUN_140009ee0();
  bVar3 = false;
  if (lVar2 != 0) {
    iVar1 = _guard_dispatch_icall(param_1);
    bVar3 = iVar1 != 0;
  }
  return bVar3;
}

