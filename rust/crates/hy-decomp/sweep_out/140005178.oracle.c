
void FUN_140005178(ulonglong param_1)

{
  byte bVar1;
  
  if (DAT_14001ad50 != DAT_14001a040) {
                    /* WARNING: Subroutine does not return */
    FUN_140005910();
  }
  bVar1 = 0x40 - ((byte)DAT_14001a040 & 0x3f) & 0x3f;
  DAT_14001ad50 = (param_1 >> bVar1 | param_1 << 0x40 - bVar1) ^ DAT_14001a040;
  return;
}

