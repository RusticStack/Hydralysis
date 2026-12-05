
undefined8 FUN_140004c70(void)

{
  int iVar1;
  undefined8 uVar2;
  byte *pbVar3;
  longlong *plVar4;
  
  plVar4 = DAT_14001ad30;
  if (DAT_14001ad30 == (longlong *)0x0) {
LAB_140004c99:
    uVar2 = 0xffffffff;
  }
  else {
    for (; *plVar4 != 0; plVar4 = plVar4 + 1) {
      iVar1 = FUN_140008110(0,0,*plVar4,0xffffffff);
      if (iVar1 == 0) goto LAB_140004c99;
      pbVar3 = _calloc_base((longlong)iVar1,1);
      if (pbVar3 == (byte *)0x0) {
        pbVar3 = (byte *)0x0;
LAB_140004d44:
        FUN_1400066f0(pbVar3);
        goto LAB_140004c99;
      }
      iVar1 = FUN_140008110(0,0,*plVar4,0xffffffff);
      if (iVar1 == 0) goto LAB_140004d44;
      thunk_FUN_140008300(pbVar3,0);
      FUN_1400066f0((LPVOID)0x0);
    }
    uVar2 = 0;
  }
  return uVar2;
}

