
undefined8 FUN_140001710(bool param_1,char param_2)

{
  longlong in_RAX;
  uint7 extraout_var;
  
  if ((DAT_14001aad0 == '\0') || (param_2 == '\0')) {
    FUN_1400058d8(param_1);
    FUN_140001fc0(param_1);
    in_RAX = (ulonglong)extraout_var << 8;
  }
  return CONCAT71((int7)((ulonglong)in_RAX >> 8),1);
}

