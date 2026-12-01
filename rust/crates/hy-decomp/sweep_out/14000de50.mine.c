
void FUN_14000de50(ulonglong param_1,longlong param_2)

{
  code *pcVar1;
  byte bVar2;
  longlong lVar3;
  byte bVar4;
  uint uVar5;
  ulonglong uVar6;
  byte *pbVar7;
  byte *pbVar8;
  uint uVar9;
  int *in_R8;
  ulonglong uVar10;
  
  if (((longlong)*in_R8 & 4U) == 0) {
    uVar6 = param_1;
  }
  else {
    uVar6 = (longlong)in_R8[1] + param_1 & (longlong)-in_R8[2];
  }
  pbVar7 = (byte *)(*(longlong *)(param_2 + 8) +
                   (ulonglong)*(uint *)(*(longlong *)(param_2 + 0x10) + 8));
  bVar4 = pbVar7[3];
  if ((*pbVar7 & 7) < 3) {
    if ((bVar4 & 0xf) != 0) {
LAB_14000dfc1:
      uVar10 = (ulonglong)bVar4 & 0xfffffffffffffff0;
      goto LAB_14000dfc5;
    }
  }
  else {
    uVar9 = bVar4 & 0x1f;
    if ((bVar4 & 0x1f) != 0) {
      if ((*pbVar7 & 0x40) == 0) {
        lVar3 = (ulonglong)uVar9 + 4;
      }
      else {
        lVar3 = (ulonglong)uVar9 * 2 + 5;
      }
      pbVar7 = pbVar7 + lVar3;
      uVar10 = 0;
      uVar5 = 0;
      pbVar8 = pbVar7;
      if (bVar4 >> 5 != 0) {
        do {
          pbVar7 = pbVar8 + 3;
          bVar2 = *pbVar8 >> 3;
          if (bVar2 != 0) {
            if ((*pbVar8 & 2) == 0) {
              pbVar7 = pbVar8 + (ulonglong)bVar2 + 6;
            }
            else {
              pbVar7 = pbVar7 + (ulonglong)bVar2 * 2 + 4;
            }
          }
          uVar5 = uVar5 + 1;
          pbVar8 = pbVar7;
        } while (uVar5 < bVar4 >> 5);
      }
      uVar5 = 0;
      if ((bVar4 & 0x1f) != 0) {
        do {
          bVar4 = *pbVar7;
          if (bVar4 < 4) {
LAB_14000df6f:
            if (bVar4 == 0) {
              bVar4 = pbVar7[1];
              goto LAB_14000dfc1;
            }
            if (0x20 < bVar4) goto caseD_4;
          }
          else {
            bVar2 = bVar4 & 0xf;
            if (((byte)((bVar4 & 0xf) - 8) < 3) || (bVar2 = bVar4 & 7, (byte)((bVar4 & 7) - 4) < 4))
            {
              bVar4 = bVar2;
              goto LAB_14000df6f;
            }
            if ((bVar4 & 0x3f) != 0x20) goto caseD_4;
            bVar4 = 0x20;
          }
                    /* WARNING (jumptable): Sanity check requires truncation of jumptable */
                    /* WARNING: Could not find normalized switch variable to match jumptable */
          switch((&DAT_14000e008)[bVar4]) {
          case 0:
            lVar3 = 2;
            break;
          case 1:
            lVar3 = 5;
            break;
          case 2:
            lVar3 = 3;
            break;
          case 3:
            lVar3 = 1;
            break;
          case 4:
caseD_4:
            FUN_14000de20();
            pcVar1 = (code *)swi(3);
            (*pcVar1)();
            return;
          }
          pbVar7 = pbVar7 + lVar3;
          uVar5 = uVar5 + 1;
        } while (uVar5 < uVar9);
      }
      goto LAB_14000dfc5;
    }
  }
  uVar10 = 0;
LAB_14000dfc5:
  uVar6 = uVar10 + param_1 ^ *(ulonglong *)(((longlong)*in_R8 & 0xfffffffffffffff8U) + uVar6);
  if ((uVar6 == DAT_14001a040) && ((short)(uVar6 >> 0x30) == 0)) {
    return;
  }
  pcVar1 = (code *)swi(0x29);
  (*pcVar1)(2);
  return;
}

