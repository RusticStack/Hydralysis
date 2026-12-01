
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

void FUN_14000de50(undefined8 param_1,longlong param_2)

{
  code *pcVar1;
  byte bVar2;
  longlong lVar3;
  byte bVar4;
  uint uVar5;
  byte *pbVar6;
  byte *pbVar7;
  uint uVar8;
  
  pbVar6 = (byte *)(*(longlong *)(param_2 + 8) +
                   (ulonglong)*(uint *)(*(longlong *)(param_2 + 0x10) + 8));
  bVar4 = pbVar6[3];
  if (2 < (*pbVar6 & 7)) {
    uVar8 = bVar4 & 0x1f;
    if ((bVar4 & 0x1f) != 0) {
      if ((*pbVar6 & 0x40) == 0) {
        lVar3 = (ulonglong)uVar8 + 4;
      }
      else {
        lVar3 = (ulonglong)uVar8 * 2 + 5;
      }
      pbVar6 = pbVar6 + lVar3;
      uVar5 = 0;
      pbVar7 = pbVar6;
      if (bVar4 >> 5 != 0) {
        do {
          pbVar6 = pbVar7 + 3;
          bVar2 = *pbVar7 >> 3;
          if (bVar2 != 0) {
            if ((*pbVar7 & 2) == 0) {
              pbVar6 = pbVar7 + (ulonglong)bVar2 + 6;
            }
            else {
              pbVar6 = pbVar6 + (ulonglong)bVar2 * 2 + 4;
            }
          }
          uVar5 = uVar5 + 1;
          pbVar7 = pbVar6;
        } while (uVar5 < bVar4 >> 5);
      }
      uVar5 = 0;
      if ((bVar4 & 0x1f) != 0) {
        do {
          bVar4 = *pbVar6;
          if (bVar4 < 4) {
LAB_14000df6f:
            if (bVar4 == 0) {
              return;
            }
            if (0x20 < bVar4) goto switchD_14000df8f_caseD_4;
          }
          else {
            bVar2 = bVar4 & 0xf;
            if (((byte)((bVar4 & 0xf) - 8) < 3) || (bVar2 = bVar4 & 7, (byte)((bVar4 & 7) - 4) < 4))
            {
              bVar4 = bVar2;
              goto LAB_14000df6f;
            }
            if ((bVar4 & 0x3f) != 0x20) goto switchD_14000df8f_caseD_4;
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
switchD_14000df8f_caseD_4:
            FUN_14000de20();
            pcVar1 = (code *)swi(3);
            (*pcVar1)();
            return;
          }
          pbVar6 = pbVar6 + lVar3;
          uVar5 = uVar5 + 1;
        } while (uVar5 < uVar8);
      }
    }
  }
  return;
}

