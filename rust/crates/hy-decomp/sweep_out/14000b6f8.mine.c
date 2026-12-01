
byte * FUN_14000b6f8(uchar *param_1,uchar *param_2)

{
  __acrt_ptd *p_Var1;
  byte *pbVar2;
  longlong alStack_28 [2];
  longlong lStack_18;
  char cStack_10;
  
  if ((param_1 == (uchar *)0x0) || (param_2 == (uchar *)0x0)) {
    p_Var1 = FUN_14000664c();
    *(undefined4 *)p_Var1 = 0x16;
    FUN_1400064a4();
  }
  else if (param_1 < param_2) {
    _LocaleUpdate::_LocaleUpdate((__crt_locale_pointers *)alStack_28);
    pbVar2 = param_2 + -1;
    if (*(int *)(lStack_18 + 8) != 0) {
      do {
        pbVar2 = pbVar2 + -1;
        if (pbVar2 < param_1) break;
      } while ((*(byte *)((ulonglong)*pbVar2 + 0x19 + lStack_18) & 4) != 0);
      pbVar2 = param_2 + (-1 - (ulonglong)((int)param_2 - (int)pbVar2 & 1));
    }
    if (cStack_10 != '\0') {
      *(uint *)(alStack_28[0] + 0x3a8) = *(uint *)(alStack_28[0] + 0x3a8) & 0xfffffffd;
    }
    return pbVar2;
  }
  return (byte *)0x0;
}

