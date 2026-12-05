
ulonglong FUN_140001510(void)

{
  ulonglong uVar1;
  bool bVar2;
  undefined7 extraout_var;
  ulonglong uVar3;
  longlong unaff_GS_OFFSET;
  
  bVar2 = FUN_140001d60();
  uVar3 = CONCAT71(extraout_var,bVar2);
  if ((int)uVar3 != 0) {
    uVar1 = *(ulonglong *)(*(longlong *)(unaff_GS_OFFSET + 0x30) + 8);
    uVar3 = 0;
    LOCK();
    bVar2 = DAT_14001aac8 == 0;
    if (bVar2) {
      DAT_14001aac8 = uVar1;
    }
    else {
      uVar3 = DAT_14001aac8;
    }
    UNLOCK();
    while (!bVar2) {
      if (uVar1 == uVar3) {
        return CONCAT71((int7)(uVar3 >> 8),1);
      }
      uVar3 = 0;
      LOCK();
      bVar2 = DAT_14001aac8 == 0;
      if (bVar2) {
        DAT_14001aac8 = uVar1;
      }
      else {
        uVar3 = DAT_14001aac8;
      }
      UNLOCK();
    }
  }
  return uVar3 & 0xffffffffffffff00;
}

