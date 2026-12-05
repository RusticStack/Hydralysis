
byte * thunk_FUN_140008300(byte *param_1,int param_2)

{
  byte bVar1;
  __acrt_ptd *p_Var2;
  byte *pbVar3;
  longlong lVar4;
  ulonglong uVar5;
  byte *pbVar6;
  longlong *plVar7;
  char *pcVar8;
  undefined8 uVar9;
  LPCWSTR pWVar10;
  longlong *plVar11;
  ulonglong uVar12;
  byte *pbVar13;
  longlong lVar14;
  
  pbVar13 = (byte *)0x0;
  if (param_1 == (byte *)0x0) {
    p_Var2 = FUN_14000664c();
    *(undefined4 *)p_Var2 = 0x16;
    return (byte *)0xffffffffffffffff;
  }
  pbVar3 = (byte *)FUN_14000e1a0((ulonglong)param_1,'=');
  if ((pbVar3 == (byte *)0x0) || (pbVar3 == param_1)) {
    p_Var2 = FUN_14000664c();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_1400066f0(param_1);
    return (byte *)0xffffffffffffffff;
  }
  bVar1 = pbVar3[1];
  if (DAT_14001ad28 == DAT_14001ad40) {
    DAT_14001ad28 = FUN_140008658(DAT_14001ad28);
  }
  if (DAT_14001ad28 == (longlong *)0x0) {
    if ((param_2 == 0) || (DAT_14001ad30 == (LPVOID)0x0)) {
      if (bVar1 == 0) goto LAB_14000850a;
      DAT_14001ad28 = _calloc_base(1,8);
      FUN_1400066f0((LPVOID)0x0);
      if (DAT_14001ad28 != (longlong *)0x0) {
        if (DAT_14001ad30 == (LPVOID)0x0) {
          DAT_14001ad30 = _calloc_base(1,8);
          FUN_1400066f0((LPVOID)0x0);
          if (DAT_14001ad30 == (LPVOID)0x0) goto LAB_1400083b2;
        }
LAB_140008451:
        if (DAT_14001ad28 != (longlong *)0x0) goto LAB_14000845a;
      }
    }
    else {
      lVar4 = FUN_140004d88();
      if (lVar4 != 0) {
        if (DAT_14001ad28 == DAT_14001ad40) {
          DAT_14001ad28 = FUN_140008658(DAT_14001ad28);
        }
        goto LAB_140008451;
      }
      p_Var2 = FUN_14000664c();
      *(undefined4 *)p_Var2 = 0x16;
    }
  }
  else {
LAB_14000845a:
    plVar7 = DAT_14001ad28;
    uVar12 = (longlong)pbVar3 - (longlong)param_1;
    pbVar6 = (byte *)*DAT_14001ad28;
    plVar11 = DAT_14001ad28;
    while (pbVar6 != (byte *)0x0) {
      uVar5 = FUN_14000bb80(param_1,pbVar6,uVar12);
      if (((int)uVar5 == 0) &&
         ((*(char *)(uVar12 + *plVar11) == '=' || (*(char *)(uVar12 + *plVar11) == '\0')))) {
        uVar12 = (longlong)plVar11 - (longlong)plVar7 >> 3;
        goto LAB_1400084a0;
      }
      plVar11 = plVar11 + 1;
      pbVar6 = (byte *)*plVar11;
    }
    uVar12 = -((longlong)plVar11 - (longlong)plVar7 >> 3);
LAB_1400084a0:
    if ((-1 < (longlong)uVar12) && (*plVar7 != 0)) {
      FUN_1400066f0((LPVOID)plVar7[uVar12]);
      if (bVar1 == 0) {
        for (; plVar7[uVar12] != 0; uVar12 = uVar12 + 1) {
          plVar7[uVar12] = plVar7[uVar12 + 1];
        }
        plVar7 = _recalloc_base(plVar7,uVar12,8);
        FUN_1400066f0((LPVOID)0x0);
        pbVar6 = param_1;
        if (plVar7 != (longlong *)0x0) {
          DAT_14001ad28 = plVar7;
        }
      }
      else {
        plVar7[uVar12] = (longlong)param_1;
LAB_140008565:
        pbVar6 = (byte *)0x0;
      }
      if (param_2 == 0) {
LAB_140008608:
        FUN_1400066f0(pbVar6);
        return (byte *)0x0;
      }
      lVar4 = -1;
      do {
        lVar14 = lVar4;
        lVar4 = lVar14 + 1;
      } while (param_1[lVar14 + 1] != 0);
      pcVar8 = _calloc_base(lVar14 + 3,1);
      if (pcVar8 == (char *)0x0) {
        FUN_1400066f0((LPVOID)0x0);
      }
      else {
        uVar9 = FUN_140005950(pcVar8,lVar14 + 3,(longlong)param_1);
        if ((int)uVar9 != 0) {
                    /* WARNING: Subroutine does not return */
          _invoke_watson((wchar_t *)0x0,(wchar_t *)0x0,(wchar_t *)0x0,0,0);
        }
        pbVar3[(longlong)pcVar8 - (longlong)param_1] = 0;
        pWVar10 = FUN_14000bd24(pcVar8,(char *)(-(ulonglong)(bVar1 != 0) &
                                               (ulonglong)
                                               (pbVar3 + ((longlong)pcVar8 - (longlong)param_1) + 1)
                                               ));
        if ((int)pWVar10 != 0) {
          FUN_1400066f0(pcVar8);
          goto LAB_140008608;
        }
        p_Var2 = FUN_14000664c();
        *(undefined4 *)p_Var2 = 0x2a;
        FUN_1400066f0(pcVar8);
        pbVar13 = (byte *)0xffffffff;
      }
      FUN_1400066f0(pbVar6);
      return pbVar13;
    }
    if (bVar1 == 0) {
LAB_14000850a:
      uVar12 = 0;
      goto LAB_1400083b6;
    }
    uVar5 = -uVar12 + 2;
    if ((-uVar12 <= uVar5) && (uVar5 < 0x1fffffffffffffff)) {
      plVar7 = _recalloc_base(plVar7,uVar5,8);
      FUN_1400066f0((LPVOID)0x0);
      if (plVar7 != (longlong *)0x0) {
        plVar7[-uVar12] = (longlong)param_1;
        plVar7[1 - uVar12] = 0;
        DAT_14001ad28 = plVar7;
        goto LAB_140008565;
      }
    }
  }
LAB_1400083b2:
  uVar12 = 0xffffffffffffffff;
LAB_1400083b6:
  FUN_1400066f0(param_1);
  return (byte *)(uVar12 & 0xffffffff);
}

