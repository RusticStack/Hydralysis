
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

ulonglong entry(void)

{
  longlong lVar1;
  bool bVar2;
  bool bVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  longlong *plVar6;
  ulonglong uVar7;
  ulonglong *puVar8;
  int *piVar9;
  uint unaff_EBX;
  undefined8 in_R9;
  undefined1 uVar10;
  
  FUN_140001780();
  uVar4 = FUN_140001560(1);
  if ((char)uVar4 == '\0') {
    FUN_140001920(7);
  }
  else {
    bVar2 = false;
    uVar10 = 0;
    uVar4 = FUN_140001510();
    unaff_EBX = (uint)uVar4 & 0xff;
    if (DAT_14001aac0 != 1) {
      if (DAT_14001aac0 == 0) {
        DAT_14001aac0 = 1;
        uVar5 = FUN_140004e98((undefined8 *)&DAT_1400102a0,(undefined8 *)&DAT_1400102d8);
        if ((int)uVar5 != 0) {
          return 0xff;
        }
        FUN_140004e60((undefined8 *)&DAT_140010288,(undefined8 *)&DAT_140010298);
        DAT_14001aac0 = 2;
      }
      else {
        bVar2 = true;
        uVar10 = 1;
      }
      FUN_1400016e0((char)uVar4);
      plVar6 = (longlong *)FUN_1400018f0();
      if ((*plVar6 != 0) && (uVar7 = FUN_140001640((longlong)plVar6), (char)uVar7 != '\0')) {
        (*(code *)*plVar6)(0,2,0,in_R9,uVar10);
      }
      puVar8 = (ulonglong *)FUN_140001900();
      if ((*puVar8 != 0) && (uVar7 = FUN_140001640((longlong)puVar8), (char)uVar7 != '\0')) {
        FUN_140005178(*puVar8);
      }
      FUN_140004e08();
      plVar6 = FUN_140005230();
      lVar1 = *plVar6;
      piVar9 = (int *)FUN_140005228();
      uVar7 = FUN_1400010f0(*piVar9,lVar1);
      unaff_EBX = (uint)uVar7;
      bVar3 = FUN_140001940();
      if (bVar3) {
        if (!bVar2) {
          FUN_14000515c();
        }
        FUN_140001710(true,'\0');
        return uVar7 & 0xffffffff;
      }
      goto LAB_1400014df;
    }
  }
  FUN_140001920(7);
LAB_1400014df:
  FUN_1400051b4(unaff_EBX);
                    /* WARNING: Subroutine does not return */
  FUN_14000516c(unaff_EBX);
}

