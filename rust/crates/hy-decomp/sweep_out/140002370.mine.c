
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 FUN_140002370(void)

{
  uint dwFlsIndex;
  BOOL BVar1;
  
  dwFlsIndex = FlsAlloc((PFLS_CALLBACK_FUNCTION)&LAB_140002270);
  DAT_14001a090 = dwFlsIndex;
  if (dwFlsIndex != 0xffffffff) {
    BVar1 = FlsSetValue(dwFlsIndex,&DAT_14001ab50);
    if (BVar1 != 0) {
      _DAT_14001abc8 = 0xfffffffe;
      return CONCAT31((int3)((uint)BVar1 >> 8),1);
    }
    dwFlsIndex = 0;
    if (DAT_14001a090 != 0xffffffff) {
      dwFlsIndex = FlsFree(DAT_14001a090);
      DAT_14001a090 = 0xffffffff;
    }
  }
  return dwFlsIndex & 0xffffff00;
}

