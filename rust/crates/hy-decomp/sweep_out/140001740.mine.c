
int FUN_140001740(longlong param_1)

{
  int iVar1;
  longlong lVar2;
  
  if (lRam000000014001aad8 == -1) {
    iVar1 = FUN_1400056d4();
  }
  else {
    iVar1 = _register_onexit_function(0x14001aad8,param_1);
  }
  lVar2 = 0;
  if (iVar1 == 0) {
    lVar2 = param_1;
  }
  return (lVar2 != 0) - 1;
}

