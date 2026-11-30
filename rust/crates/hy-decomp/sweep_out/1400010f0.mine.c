
undefined8 FUN_1400010f0(int param_1,longlong param_2)

{
  float fVar1;
  float fVar2;
  int iVar3;
  undefined8 uVar4;
  dword dVar5;
  code *pcVar6;
  qword qVar7;
  undefined4 auStackX_18 [4];
  
  pcVar6 = FUN_140001080;
  if (FUN_140001080 == (code)0xe9) {
    pcVar6 = FUN_140001080 + (iRam0000000140001081 + 5);
  }
  iVar3 = 0x40001020;
  if (cRam0000000140001020 == -0x17) {
    iVar3 = iRam0000000140001021 + 0x40001025;
  }
  (*pcRam0000000140010020)(pcVar6,5,0x40,auStackX_18);
  *pcVar6 = (code)0xe9;
  *(int *)(pcVar6 + 1) = (iVar3 - (int)pcVar6) + -5;
  (*pcRam0000000140010020)(pcVar6,5,auStackX_18[0],auStackX_18);
  uVar4 = (*pcRam0000000140010010)();
  (*pcRam0000000140010018)(uVar4,pcVar6,5);
  fVar2 = fRam0000000140010324;
  fVar1 = fRam0000000140010320;
  qVar7 = 0;
  while ((param_1 < 2 ||
         (iVar3 = (*pcRam0000000140010000)(*(undefined8 *)(param_2 + 8)), iVar3 == -1))) {
    iRam000000014001b5b0 = FUN_140001030();
    FUN_1400010c0(0x14001a000);
    dVar5 = (dword)qVar7;
    FUN_1400010d0(0x14001a000,dVar5 + (int)(qVar7 / 0x96) * -0x96);
    FUN_140001000(0x14001a000);
    FUN_140001090(0x14001b5a0,qVar7);
    iVar3 = FUN_140001080(qVar7);
    iRam000000014001b5b0 = iVar3 + iRam000000014001b5b0;
    FUN_1400010e0(0x14001a000,(float)(dVar5 & 3) * fVar1 + fVar2);
    (*pcRam0000000140010008)(0x32);
    qVar7 = (qword)(dVar5 + 1);
    if (11999 < (int)(dVar5 + 1)) {
      return 0;
    }
  }
  return 0;
}

