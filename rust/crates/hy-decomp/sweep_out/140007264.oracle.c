
ulonglong thunk_FUN_140006aa8(undefined8 *param_1,undefined8 *param_2)

{
  int iVar1;
  __acrt_ptd *p_Var2;
  byte *pbVar3;
  longlong *plVar4;
  LPVOID pvVar5;
  longlong lVar6;
  ulonglong uVar7;
  longlong *plVar8;
  longlong *plVar9;
  char *pcVar10;
  ulonglong uVar11;
  longlong lVar12;
  longlong lStackX_10;
  ulonglong uStackX_18;
  char *pcStackX_20;
  longlong *plStack_58;
  longlong *plStack_50;
  undefined8 uStack_48;
  
  if (param_2 == (undefined8 *)0x0) {
    p_Var2 = FUN_14000664c();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_1400064a4();
    uVar11 = 0x16;
  }
  else {
    *param_2 = 0;
    pbVar3 = (byte *)*param_1;
    plStack_58 = (longlong *)0x0;
    plStack_50 = (longlong *)0x0;
    uStack_48 = 0;
    while (plVar8 = plStack_50, plVar9 = plStack_58, pbVar3 != (byte *)0x0) {
      lStackX_10 = CONCAT53(lStackX_10._3_5_,0x3f2a);
      pbVar3 = FUN_14000b340(pbVar3,(byte *)&lStackX_10);
      if (pbVar3 == (byte *)0x0) {
        uVar7 = FUN_140006ce4((longlong)*param_1,0,0,(longlong *)&plStack_58);
        plVar9 = plStack_58;
        uVar11 = uVar7 & 0xffffffff;
        if ((int)uVar7 != 0) {
          plVar8 = plStack_58;
          if (plStack_58 != plStack_50) {
            do {
              FUN_1400066f0((LPVOID)*plVar8);
              plVar8 = plVar8 + 1;
            } while (plVar8 != plStack_50);
          }
          goto LAB_140006bf7;
        }
      }
      else {
        uVar7 = FUN_140006e68((uchar *)*param_1,pbVar3,(longlong *)&plStack_58);
        plVar9 = plStack_58;
        uVar11 = uVar7 & 0xffffffff;
        if ((int)uVar7 != 0) {
          plVar8 = plStack_58;
          if (plStack_58 != plStack_50) {
            do {
              FUN_1400066f0((LPVOID)*plVar8);
              plVar8 = plVar8 + 1;
            } while (plVar8 != plStack_50);
          }
          goto LAB_140006bf7;
        }
      }
      param_1 = param_1 + 1;
      pbVar3 = (byte *)*param_1;
    }
    uVar7 = 0;
    uStackX_18 = 0;
    uVar11 = ((longlong)plStack_50 - (longlong)plStack_58 >> 3) + 1;
    plVar4 = plStack_58;
    if (plStack_58 != plStack_50) {
      do {
        lVar6 = -1;
        do {
          lVar6 = lVar6 + 1;
        } while (*(char *)(*plVar4 + lVar6) != '\0');
        plVar4 = plVar4 + 1;
        uVar7 = uVar7 + 1 + lVar6;
      } while (plVar4 != plStack_50);
      uStackX_18 = uVar7;
    }
    pvVar5 = __acrt_allocate_buffer_for_argv(uVar11,uStackX_18,1);
    if (pvVar5 == (LPVOID)0x0) {
      FUN_1400066f0((LPVOID)0x0);
      for (plVar4 = plVar9; plVar4 != plVar8; plVar4 = plVar4 + 1) {
        FUN_1400066f0((LPVOID)*plVar4);
      }
      uVar11 = 0xffffffff;
LAB_140006bf7:
      FUN_1400066f0(plVar9);
    }
    else {
      pcVar10 = (char *)((longlong)pvVar5 + uVar11 * 8);
      pcStackX_20 = pcVar10;
      if (plVar9 != plVar8) {
        lStackX_10 = (longlong)pvVar5 - (longlong)plVar9;
        plVar4 = plVar9;
        do {
          lVar6 = -1;
          do {
            lVar12 = lVar6;
            lVar6 = lVar12 + 1;
          } while (*(char *)(*plVar4 + lVar6) != '\0');
          lVar12 = lVar12 + 2;
          iVar1 = FUN_14000b170(pcVar10,(longlong)(pcStackX_20 + (uStackX_18 - (longlong)pcVar10)),
                                *plVar4,lVar12);
          if (iVar1 != 0) {
                    /* WARNING: Subroutine does not return */
            _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
          }
          *(char **)(lStackX_10 + (longlong)plVar4) = pcVar10;
          pcVar10 = pcVar10 + lVar12;
          plVar4 = plVar4 + 1;
        } while (plVar4 != plVar8);
      }
      *param_2 = pvVar5;
      FUN_1400066f0((LPVOID)0x0);
      for (plVar4 = plVar9; plVar4 != plVar8; plVar4 = plVar4 + 1) {
        FUN_1400066f0((LPVOID)*plVar4);
      }
      FUN_1400066f0(plVar9);
      uVar11 = 0;
    }
  }
  return uVar11;
}

