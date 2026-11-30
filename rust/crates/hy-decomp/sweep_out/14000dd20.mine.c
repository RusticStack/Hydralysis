
longlong FUN_14000dd20(longlong param_1,qword param_2)

{
  longlong lVar1;
  dword dVar2;
  
  dVar2 = 0;
  param_1 = *(int *)(param_1 + 0x3c) + param_1;
  lVar1 = (qword)*(word *)(param_1 + 0x14) + 0x18 + param_1;
  if (*(word *)(param_1 + 6) != 0) {
    do {
      if ((*(dword *)(lVar1 + 0xc) <= param_2) &&
         (param_2 < *(int *)(lVar1 + 8) + *(dword *)(lVar1 + 0xc))) {
        return lVar1;
      }
      dVar2 = dVar2 + 1;
      lVar1 = lVar1 + 0x28;
    } while (dVar2 < *(word *)(param_1 + 6));
  }
  return 0;
}

