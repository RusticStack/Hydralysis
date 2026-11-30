
int FUN_14000bed0(word *param_1,word *param_2,longlong param_3)

{
  word wVar1;
  word wVar2;
  dword dVar3;
  dword dVar4;
  
  if (param_3 == 0) {
    return 0;
  }
  do {
    wVar1 = *param_1;
    dVar3 = (dword)wVar1;
    param_1 = param_1 + 1;
    wVar2 = *param_2;
    dVar4 = (dword)wVar2;
    param_2 = param_2 + 1;
    if ((dword)wVar1 != (dword)wVar2) {
      dVar3 = wVar1 + 0x20;
      if (0x19 < wVar1 - 0x41) {
        dVar3 = (dword)wVar1;
      }
      dVar4 = wVar2 + 0x20;
      if (0x19 < wVar2 - 0x41) {
        dVar4 = (dword)wVar2;
      }
    }
  } while (((dVar3 - dVar4 == 0) && (dVar3 != 0)) && (param_3 = param_3 + -1, param_3 != 0));
  return dVar3 - dVar4;
}

