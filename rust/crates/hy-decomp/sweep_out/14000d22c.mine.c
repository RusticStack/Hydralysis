
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */
/* WARNING: Function: __chkstk replaced with injection: alloca_probe */

undefined4
FUN_14000d22c(longlong *param_1,ushort *param_2,uint param_3,byte *param_4,int param_5,byte *param_6
             ,int param_7,uint param_8)

{
  int *piVar1;
  longlong lVar2;
  uint uVar3;
  ushort *puVar4;
  BOOL BVar5;
  uint uVar6;
  int iVar7;
  int iVar8;
  undefined4 uVar9;
  size_t sVar10;
  BYTE *pBVar11;
  ulonglong uVar12;
  undefined4 *puVar13;
  ulonglong uVar14;
  PCNZWCH pWVar15;
  undefined1 *puVar16;
  undefined1 *puVar17;
  undefined1 *puVar18;
  undefined4 *puVar19;
  undefined1 auStack_d8 [32];
  undefined8 local_b8;
  undefined4 local_b0;
  uint local_88 [2];
  byte *local_80;
  ushort *local_78;
  _cpinfo local_70;
  ulonglong local_58;
  
  puVar18 = auStack_d8;
  local_58 = DAT_14001a040 ^ (ulonglong)local_88;
  local_80 = param_6;
  local_88[0] = param_3;
  local_78 = param_2;
  if (param_5 < 1) {
    if (-2 < param_5) goto LAB_14000d293;
    goto LAB_14000d595;
  }
  sVar10 = __strncnt((char *)param_4,(longlong)param_5);
  param_5 = (int)sVar10;
LAB_14000d293:
  puVar18 = auStack_d8;
  if (param_7 < 1) {
    if (param_7 < -1) goto LAB_14000d595;
  }
  else {
    sVar10 = __strncnt((char *)param_6,(longlong)param_7);
    param_7 = (int)sVar10;
  }
  if (param_8 == 0) {
    param_8 = *(uint *)(*param_1 + 0xc);
  }
  if ((param_5 == 0) || (param_7 == 0)) {
    local_70.LeadByte[10] = '\0';
    local_70.LeadByte[0xb] = '\0';
    local_70._18_2_ = 0;
    local_70.MaxCharSize = 0;
    local_70.DefaultChar[0] = '\0';
    local_70.DefaultChar[1] = '\0';
    local_70.LeadByte[0] = '\0';
    local_70.LeadByte[1] = '\0';
    local_70.LeadByte[2] = '\0';
    local_70.LeadByte[3] = '\0';
    local_70.LeadByte[4] = '\0';
    local_70.LeadByte[5] = '\0';
    local_70.LeadByte[6] = '\0';
    local_70.LeadByte[7] = '\0';
    local_70.LeadByte[8] = '\0';
    local_70.LeadByte[9] = '\0';
    if (param_5 == param_7) {
LAB_14000d5b4:
      puVar18 = auStack_d8;
      uVar9 = 2;
      goto LAB_14000d597;
    }
    if (param_7 < 2) {
      if (param_5 < 2) {
        BVar5 = GetCPInfo(param_8,&local_70);
        puVar18 = auStack_d8;
        if (BVar5 == 0) goto LAB_14000d595;
        if (param_5 < 1) {
          if (param_7 < 1) goto LAB_14000d388;
          if (1 < local_70.MaxCharSize) {
            pBVar11 = local_70.LeadByte;
            while ((local_70.LeadByte[0] != 0 && (pBVar11[1] != 0))) {
              if ((*pBVar11 <= *param_6) && (*param_6 <= pBVar11[1])) goto LAB_14000d5b4;
              pBVar11 = pBVar11 + 2;
              local_70.LeadByte[0] = *pBVar11;
            }
          }
          goto LAB_14000d37e;
        }
        if (1 < local_70.MaxCharSize) {
          pBVar11 = local_70.LeadByte;
          while ((local_70.LeadByte[0] != 0 && (pBVar11[1] != 0))) {
            if ((*pBVar11 <= *param_4) && (*param_4 <= pBVar11[1])) goto LAB_14000d5b4;
            pBVar11 = pBVar11 + 2;
            local_70.LeadByte[0] = *pBVar11;
          }
        }
      }
      puVar18 = auStack_d8;
      uVar9 = 3;
    }
    else {
LAB_14000d37e:
      puVar18 = auStack_d8;
      uVar9 = 1;
    }
    goto LAB_14000d597;
  }
LAB_14000d388:
  local_b0 = 0;
  local_b8 = 0;
  uVar6 = FUN_140008080(param_8,9);
  puVar18 = auStack_d8;
  if ((uVar6 != 0) &&
     (uVar14 = (longlong)(int)uVar6 * 2 + 0x10,
     uVar14 = -(ulonglong)((ulonglong)((longlong)(int)uVar6 * 2) < uVar14) & uVar14,
     puVar18 = auStack_d8, uVar14 != 0)) {
    if (uVar14 < 0x401) {
      uVar12 = uVar14 + 0xf;
      if (uVar12 <= uVar14) {
        uVar12 = 0xffffffffffffff0;
      }
      lVar2 = -(uVar12 & 0xfffffffffffffff0);
      puVar16 = auStack_d8 + lVar2;
      puVar13 = (undefined4 *)((longlong)local_88 + lVar2);
      puVar18 = auStack_d8 + lVar2;
      if (puVar13 == (undefined4 *)0x0) goto LAB_14000d595;
      *puVar13 = 0xcccc;
LAB_14000d420:
      pWVar15 = (PCNZWCH)(puVar13 + 4);
      puVar17 = puVar16;
    }
    else {
      puVar13 = _malloc_base(uVar14);
      puVar17 = auStack_d8;
      puVar16 = auStack_d8;
      pWVar15 = (PCNZWCH)0x0;
      if (puVar13 != (undefined4 *)0x0) {
        *puVar13 = 0xdddd;
        goto LAB_14000d420;
      }
    }
    puVar18 = puVar17;
    if (pWVar15 != (PCNZWCH)0x0) {
      *(uint *)(puVar17 + 0x28) = uVar6;
      *(PCNZWCH *)(puVar17 + 0x20) = pWVar15;
      *(undefined8 *)(puVar17 + -8) = 0x14000d44a;
      iVar7 = FUN_140008080(param_8,1);
      if (iVar7 == 0) {
LAB_14000d584:
        iVar7 = *(int *)(pWVar15 + -8);
      }
      else {
        *(undefined4 *)(puVar17 + 0x28) = 0;
        *(undefined8 *)(puVar17 + 0x20) = 0;
        *(undefined8 *)(puVar17 + -8) = 0x14000d470;
        iVar7 = FUN_140008080(param_8,9);
        if ((iVar7 == 0) ||
           (uVar14 = (longlong)iVar7 * 2 + 0x10,
           uVar14 = -(ulonglong)((ulonglong)((longlong)iVar7 * 2) < uVar14) & uVar14, uVar14 == 0))
        goto LAB_14000d584;
        if (uVar14 < 0x401) {
          uVar12 = uVar14 + 0xf;
          if (uVar12 <= uVar14) {
            uVar12 = 0xffffffffffffff0;
          }
          *(undefined8 *)(puVar17 + -8) = 0x14000d4b9;
          lVar2 = -(uVar12 & 0xfffffffffffffff0);
          puVar18 = puVar17 + lVar2;
          puVar13 = (undefined4 *)(puVar17 + lVar2 + 0x50);
          if (puVar13 == (undefined4 *)0x0) goto LAB_14000d584;
          *puVar13 = 0xcccc;
          puVar17 = puVar17 + lVar2;
LAB_14000d4e5:
          puVar19 = puVar13 + 4;
          puVar18 = puVar17;
        }
        else {
          *(undefined8 *)(puVar17 + -8) = 0x14000d4d7;
          puVar13 = _malloc_base(uVar14);
          puVar19 = (undefined4 *)0x0;
          if (puVar13 != (undefined4 *)0x0) {
            *puVar13 = 0xdddd;
            goto LAB_14000d4e5;
          }
        }
        if (puVar19 == (undefined4 *)0x0) goto LAB_14000d584;
        piVar1 = puVar19 + -4;
        *(int *)(puVar18 + 0x28) = iVar7;
        *(undefined4 **)(puVar18 + 0x20) = puVar19;
        *(undefined8 *)(puVar18 + -8) = 0x14000d514;
        iVar8 = FUN_140008080(param_8,1);
        uVar3 = local_88[0];
        if (iVar8 != 0) {
          *(undefined8 *)(puVar18 + 0x40) = 0;
          *(undefined8 *)(puVar18 + 0x38) = 0;
          *(undefined8 *)(puVar18 + 0x30) = 0;
          puVar4 = local_78;
          *(int *)(puVar18 + 0x28) = iVar7;
          *(undefined4 **)(puVar18 + 0x20) = puVar19;
          *(undefined8 *)(puVar18 + -8) = 0x14000d55f;
          uVar9 = FUN_1400099a4(puVar4,uVar3,pWVar15,uVar6,*(PCNZWCH *)(puVar18 + 0x20),
                                *(int *)(puVar18 + 0x28),*(undefined8 *)(puVar18 + 0x30),
                                *(undefined8 *)(puVar18 + 0x38),*(undefined8 *)(puVar18 + 0x40));
          if (*piVar1 == 0xdddd) {
            *(undefined1 **)(puVar18 + -8) = &LAB_14000d573;
            FUN_1400066f0(piVar1);
          }
          if (*(int *)(pWVar15 + -8) == 0xdddd) {
            *(undefined1 **)(puVar18 + -8) = &LAB_14000d580;
            FUN_1400066f0(pWVar15 + -8);
          }
          goto LAB_14000d597;
        }
        if (*piVar1 == 0xdddd) {
          *(undefined1 **)(puVar18 + -8) = &LAB_14000d52c;
          FUN_1400066f0(piVar1);
        }
        iVar7 = *(int *)(pWVar15 + -8);
      }
      if (iVar7 == 0xdddd) {
        *(undefined1 **)(puVar18 + -8) = &LAB_14000d595;
        FUN_1400066f0(pWVar15 + -8);
      }
    }
  }
LAB_14000d595:
  uVar9 = 0;
LAB_14000d597:
  *(undefined8 *)(puVar18 + -8) = 0x14000d5a3;
  return uVar9;
}

