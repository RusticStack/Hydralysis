
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_1400046e0(ulonglong param_1)

{
  byte bVar1;
  
  bVar1 = 0x40 - ((byte)DAT_14001a040 & 0x3f) & 0x3f;
  _DAT_14001ac10 = (param_1 >> bVar1 | param_1 << 0x40 - bVar1) ^ DAT_14001a040;
  return;
}

