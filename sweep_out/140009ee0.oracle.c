
ulonglong FUN_140009ee0(void)

{
  byte bVar1;
  ulonglong uVar2;
  
  __acrt_lock(0);
  bVar1 = (byte)DAT_14001a040 & 0x3f;
  uVar2 = DAT_14001b538 ^ DAT_14001a040;
  __acrt_unlock(0);
  return uVar2 >> bVar1 | uVar2 << 0x40 - bVar1;
}

