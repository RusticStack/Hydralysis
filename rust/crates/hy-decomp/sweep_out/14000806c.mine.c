
/* WARNING: Removing unreachable block (ram,0x00014000802f) */

bool FUN_14000806c(uint param_1)

{
  byte bVar1;
  longlong alStack_28 [2];
  longlong lStack_18;
  char cStack_10;
  
  _LocaleUpdate::_LocaleUpdate((__crt_locale_pointers *)alStack_28);
  bVar1 = *(byte *)(((ulonglong)param_1 & 0xff) + 0x19 + lStack_18);
  if (cStack_10 != '\0') {
    *(uint *)(alStack_28[0] + 0x3a8) = *(uint *)(alStack_28[0] + 0x3a8) & 0xfffffffd;
  }
  return (bVar1 & 4) != 0;
}

