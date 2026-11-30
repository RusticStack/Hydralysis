
bool FUN_140001940(void)

{
  short *psVar1;
  longlong lVar2;
  
  psVar1 = (short *)(*pcRam0000000140010060)(0);
  if ((((psVar1 == (short *)0x0) || (*psVar1 != 0x5a4d)) ||
      (lVar2 = (longlong)*(int *)(psVar1 + 0x1e), *(int *)(lVar2 + (longlong)psVar1) != 0x4550)) ||
     ((*(short *)(lVar2 + 0x18 + (longlong)psVar1) != 0x20b ||
      (*(dword *)(lVar2 + 0x84 + (longlong)psVar1) < 0xf)))) {
    return false;
  }
  return *(int *)(lVar2 + 0xf8 + (longlong)psVar1) != 0;
}

