
undefined4 FUN_1400060f0(void)

{
  BOOL in_EAX;
  
  if (DAT_14001a0b0 != 0xffffffff) {
    in_EAX = FlsFree(DAT_14001a0b0);
    DAT_14001a0b0 = 0xffffffff;
  }
  return CONCAT31((int3)((uint)in_EAX >> 8),1);
}

