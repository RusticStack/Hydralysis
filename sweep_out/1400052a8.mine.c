
undefined4 FUN_1400052a8(void)

{
  undefined4 uVar1;
  
  uVar1 = DAT_14001ad90;
  LOCK();
  DAT_14001ad90 = 1;
  UNLOCK();
  return uVar1;
}

