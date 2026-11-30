
int FUN_140001740(longlong param_1)

{
  int iVar1;
  longlong lVar2;
  
  if (DAT_14001aad8 == -1) {
    iVar1 = FUN_1400056d4(param_1);
  }
  else {
    iVar1 = _register_onexit_function(&DAT_14001aad8,param_1);
  }
  lVar2 = 0;
  if (iVar1 == 0) {
    lVar2 = param_1;
  }
  return (lVar2 != 0) - 1;
}

