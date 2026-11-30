
void FUN_14000aba4(undefined2 *param_1)

{
  qword qVar1;
  dword adStack_18 [4];
  
  adStack_18[0] = 0;
  qVar1 = FUN_14000a9e4(adStack_18);
  if (qVar1 < 5) {
    if (0xffff < adStack_18[0]) {
      adStack_18[0] = 0xfffd;
    }
    if (param_1 != (undefined2 *)0x0) {
      *param_1 = (short)adStack_18[0];
    }
  }
  return;
}

