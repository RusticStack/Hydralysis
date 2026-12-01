
/* WARNING: Function: __chkstk replaced with injection: alloca_probe */
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */

ulonglong FUN_14000b794(longlong *param_1,ushort *param_2,uint param_3,char *param_4,int param_5,
                       undefined8 param_6,int param_7,uint param_8,int param_9)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  ulonglong uVar5;
  undefined4 *puVar6;
  ulonglong uVar7;
  LPCWSTR pWVar8;
  undefined1 *puVar9;
  undefined1 *puVar10;
  undefined1 *puVar11;
  undefined1 *puVar12;
  undefined4 *puVar13;
  undefined1 auStack_88 [32];
  undefined8 local_68;
  undefined4 local_60;
  undefined4 local_38 [2];
  ulonglong local_30;
  
  local_30 = DAT_14001a040 ^ (ulonglong)local_38;
  if (0 < param_5) {
    __strncnt(param_4,(longlong)param_5);
  }
  if (param_8 == 0) {
    param_8 = *(uint *)(*param_1 + 0xc);
  }
  local_60 = 0;
  local_68 = 0;
  uVar5 = FUN_140008080(param_8,(ulonglong)((-(uint)(param_9 != 0) & 8) + 1));
  puVar11 = auStack_88;
  uVar3 = (uint)uVar5;
  puVar12 = auStack_88;
  if (uVar3 == 0) goto LAB_14000ba9f;
  uVar5 = (longlong)(int)uVar3 * 2 + 0x10;
  uVar5 = -(ulonglong)((ulonglong)((longlong)(int)uVar3 * 2) < uVar5) & uVar5;
  if (uVar5 == 0) {
    pWVar8 = (LPCWSTR)0x0;
LAB_14000ba85:
    uVar5 = 0;
    if (pWVar8 != (LPCWSTR)0x0) goto LAB_14000ba8c;
  }
  else {
    if (uVar5 < 0x401) {
      uVar7 = uVar5 + 0xf;
      if (uVar7 <= uVar5) {
        uVar7 = 0xffffffffffffff0;
      }
      lVar1 = -(uVar7 & 0xfffffffffffffff0);
      puVar11 = auStack_88 + lVar1;
      puVar9 = auStack_88 + lVar1;
      puVar13 = (undefined4 *)((longlong)local_38 + lVar1);
      pWVar8 = (LPCWSTR)0x0;
      if (puVar13 == (undefined4 *)0x0) goto LAB_14000ba85;
      *puVar13 = 0xcccc;
LAB_14000b8a0:
      pWVar8 = (LPCWSTR)(puVar13 + 4);
      puVar11 = puVar9;
    }
    else {
      puVar13 = _malloc_base(uVar5);
      puVar11 = auStack_88;
      puVar9 = auStack_88;
      pWVar8 = (LPCWSTR)0x0;
      if (puVar13 != (undefined4 *)0x0) {
        *puVar13 = 0xdddd;
        goto LAB_14000b8a0;
      }
    }
    if (pWVar8 == (LPCWSTR)0x0) goto LAB_14000ba85;
    *(uint *)(puVar11 + 0x28) = uVar3;
    *(LPCWSTR *)(puVar11 + 0x20) = pWVar8;
    *(undefined8 *)(puVar11 + -8) = 0x14000b8ca;
    iVar2 = FUN_140008080(param_8,1);
    if (iVar2 == 0) goto LAB_14000ba85;
    *(undefined8 *)(puVar11 + 0x40) = 0;
    *(undefined8 *)(puVar11 + 0x38) = 0;
    *(undefined8 *)(puVar11 + 0x30) = 0;
    *(undefined4 *)(puVar11 + 0x28) = 0;
    *(undefined8 *)(puVar11 + 0x20) = 0;
    *(undefined8 *)(puVar11 + -8) = 0x14000b8fd;
    iVar2 = FUN_140009a9c(param_2,param_3,pWVar8,uVar3,*(LPWSTR *)(puVar11 + 0x20),
                          *(int *)(puVar11 + 0x28),*(undefined8 *)(puVar11 + 0x30),
                          *(undefined8 *)(puVar11 + 0x38),*(undefined8 *)(puVar11 + 0x40));
    uVar5 = (ulonglong)iVar2;
    if (iVar2 == 0) goto LAB_14000ba85;
    if ((param_3 & 0x400) == 0) {
      uVar7 = uVar5 * 2 + 0x10;
      uVar7 = -(ulonglong)(uVar5 * 2 < uVar7) & uVar7;
      if (uVar7 == 0) {
        puVar13 = (undefined4 *)0x0;
        goto LAB_14000ba68;
      }
      if (uVar7 < 0x401) {
        uVar5 = uVar7 + 0xf;
        if (uVar5 <= uVar7) {
          uVar5 = 0xffffffffffffff0;
        }
        *(undefined8 *)(puVar11 + -8) = 0x14000b9a0;
        lVar1 = -(uVar5 & 0xfffffffffffffff0);
        puVar10 = puVar11 + lVar1;
        puVar6 = (undefined4 *)(puVar11 + lVar1 + 0x50);
        puVar11 = puVar11 + lVar1;
        if (puVar6 != (undefined4 *)0x0) {
          *puVar6 = 0xcccc;
          puVar11 = puVar10;
LAB_14000b9ce:
          puVar13 = puVar6 + 4;
          goto LAB_14000b9d2;
        }
      }
      else {
        *(undefined8 *)(puVar11 + -8) = 0x14000b9be;
        puVar6 = _malloc_base(uVar7);
        puVar13 = (undefined4 *)0x0;
        if (puVar6 != (undefined4 *)0x0) {
          *puVar6 = 0xdddd;
          goto LAB_14000b9ce;
        }
LAB_14000b9d2:
        if (puVar13 != (undefined4 *)0x0) {
          *(undefined8 *)(puVar11 + 0x40) = 0;
          *(undefined8 *)(puVar11 + 0x38) = 0;
          *(undefined8 *)(puVar11 + 0x30) = 0;
          *(int *)(puVar11 + 0x28) = iVar2;
          *(undefined4 **)(puVar11 + 0x20) = puVar13;
          *(undefined8 *)(puVar11 + -8) = 0x14000ba04;
          iVar4 = FUN_140009a9c(param_2,param_3,pWVar8,uVar3,*(LPWSTR *)(puVar11 + 0x20),
                                *(int *)(puVar11 + 0x28),*(undefined8 *)(puVar11 + 0x30),
                                *(undefined8 *)(puVar11 + 0x38),*(undefined8 *)(puVar11 + 0x40));
          if (iVar4 != 0) {
            *(undefined8 *)(puVar11 + 0x38) = 0;
            *(undefined8 *)(puVar11 + 0x30) = 0;
            if (param_7 == 0) {
              *(undefined4 *)(puVar11 + 0x28) = 0;
              *(undefined8 *)(puVar11 + 0x20) = 0;
              *(undefined8 *)(puVar11 + -8) = 0x14000ba32;
              uVar3 = FUN_140008110(param_8,0,puVar13,iVar2);
              if (uVar3 == 0) goto LAB_14000ba68;
            }
            else {
              *(int *)(puVar11 + 0x28) = param_7;
              *(undefined8 *)(puVar11 + 0x20) = param_6;
              *(undefined8 *)(puVar11 + -8) = 0x14000ba4c;
              uVar3 = FUN_140008110(param_8,0,puVar13,iVar2);
              if (uVar3 == 0) goto LAB_14000ba6d;
            }
            uVar5 = (ulonglong)uVar3;
            if (puVar13[-4] == 0xdddd) {
              *(undefined8 *)(puVar11 + -8) = 0x14000ba63;
              FUN_1400066f0(puVar13 + -4);
            }
            goto LAB_14000ba8c;
          }
LAB_14000ba68:
          if (puVar13 != (undefined4 *)0x0) {
LAB_14000ba6d:
            if (puVar13[-4] == 0xdddd) {
              *(undefined1 **)(puVar11 + -8) = &LAB_14000ba7e;
              FUN_1400066f0(puVar13 + -4);
            }
          }
        }
      }
      uVar5 = 0;
    }
    else if (param_7 != 0) {
      if (iVar2 <= param_7) {
        *(undefined8 *)(puVar11 + 0x40) = 0;
        *(undefined8 *)(puVar11 + 0x38) = 0;
        *(undefined8 *)(puVar11 + 0x30) = 0;
        *(int *)(puVar11 + 0x28) = param_7;
        *(undefined8 *)(puVar11 + 0x20) = param_6;
        *(undefined8 *)(puVar11 + -8) = 0x14000b955;
        uVar3 = FUN_140009a9c(param_2,param_3,pWVar8,uVar3,*(LPWSTR *)(puVar11 + 0x20),
                              *(int *)(puVar11 + 0x28),*(undefined8 *)(puVar11 + 0x30),
                              *(undefined8 *)(puVar11 + 0x38),*(undefined8 *)(puVar11 + 0x40));
        uVar5 = (ulonglong)uVar3;
        if (uVar3 != 0) goto LAB_14000ba8c;
      }
      goto LAB_14000ba85;
    }
LAB_14000ba8c:
    if (*(int *)(pWVar8 + -8) == 0xdddd) {
      *(undefined1 **)(puVar11 + -8) = &LAB_14000ba9d;
      FUN_1400066f0(pWVar8 + -8);
    }
  }
  uVar5 = uVar5 & 0xffffffff;
  puVar12 = puVar11;
LAB_14000ba9f:
  *(undefined8 *)(puVar12 + -8) = 0x14000baab;
  return uVar5;
}

