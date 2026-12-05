
undefined8 FUN_140005828(void)

{
  uint uVar1;
  ulonglong uVar2;
  
  LOCK();
  uVar1 = *DAT_14001adf0;
  uVar2 = (ulonglong)uVar1;
  *DAT_14001adf0 = *DAT_14001adf0 - 1;
  UNLOCK();
  if ((uVar1 == 1) && (DAT_14001adf0 != (uint *)&DAT_14001a0d0)) {
    uVar2 = FUN_1400066f0(DAT_14001adf0);
    DAT_14001adf0 = (uint *)&DAT_14001a0d0;
  }
  return CONCAT71((int7)(uVar2 >> 8),1);
}

