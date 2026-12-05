
/* WARNING: Function: __security_check_cookie replaced with injection: security_check_cookie */
/* WARNING: Function: __chkstk replaced with injection: alloca_probe */

BOOL FUN_140009174(__crt_locale_pointers *param_1,DWORD param_2,undefined8 param_3,
                  undefined8 param_4,LPWORD param_5,uint param_6,int param_7)

{
  ulonglong uVar1;
  longlong lVar2;
  int iVar3;
  ulonglong uVar4;
  undefined4 *puVar5;
  ulonglong uVar6;
  undefined1 (*lpSrcStr) [32];
  undefined1 *puVar7;
  undefined1 *puVar8;
  BOOL BVar9;
  undefined1 auStack_88 [32];
  undefined8 local_68;
  undefined4 local_60;
  undefined4 local_58 [2];
  longlong local_50;
  longlong local_48;
  char local_38;
  ulonglong local_30;
  
  local_30 = DAT_14001a040 ^ (ulonglong)local_58;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&local_50,param_1);
  if (param_6 == 0) {
    param_6 = *(uint *)(local_48 + 0xc);
  }
  local_60 = 0;
  local_68 = 0;
  iVar3 = FUN_140008080(param_6,(ulonglong)((-(uint)(param_7 != 0) & 8) + 1));
  puVar8 = auStack_88;
  if (iVar3 == 0) {
    BVar9 = 0;
    puVar8 = auStack_88;
    goto LAB_1400092ca;
  }
  uVar1 = (longlong)iVar3 * 2;
  uVar6 = -(ulonglong)(uVar1 < uVar1 + 0x10) & uVar1 + 0x10;
  if (uVar6 == 0) {
    lpSrcStr = (undefined1 (*) [32])0x0;
LAB_1400092b2:
    BVar9 = 0;
    if (lpSrcStr == (undefined1 (*) [32])0x0) goto LAB_1400092ca;
  }
  else {
    if (uVar6 < 0x401) {
      uVar4 = uVar6 + 0xf;
      if (uVar4 <= uVar6) {
        uVar4 = 0xffffffffffffff0;
      }
      lVar2 = -(uVar4 & 0xfffffffffffffff0);
      puVar8 = auStack_88 + lVar2;
      puVar7 = auStack_88 + lVar2;
      puVar5 = (undefined4 *)((longlong)local_58 + lVar2);
      lpSrcStr = (undefined1 (*) [32])0x0;
      if (puVar5 == (undefined4 *)0x0) goto LAB_1400092b2;
      *puVar5 = 0xcccc;
LAB_140009260:
      lpSrcStr = (undefined1 (*) [32])(puVar5 + 4);
      puVar8 = puVar7;
    }
    else {
      puVar5 = _malloc_base(uVar6);
      puVar8 = auStack_88;
      puVar7 = auStack_88;
      lpSrcStr = (undefined1 (*) [32])0x0;
      if (puVar5 != (undefined4 *)0x0) {
        *puVar5 = 0xdddd;
        goto LAB_140009260;
      }
    }
    if (lpSrcStr == (undefined1 (*) [32])0x0) goto LAB_1400092b2;
    *(undefined8 *)(puVar8 + -8) = 0x140009276;
    FUN_14000ea10(lpSrcStr,0,uVar1);
    *(int *)(puVar8 + 0x28) = iVar3;
    *(undefined1 (**) [32])(puVar8 + 0x20) = lpSrcStr;
    *(undefined8 *)(puVar8 + -8) = 0x140009292;
    iVar3 = FUN_140008080(param_6,1);
    if (iVar3 == 0) goto LAB_1400092b2;
    *(undefined8 *)(puVar8 + -8) = 0x1400092ac;
    BVar9 = GetStringTypeW(param_2,(LPCWSTR)lpSrcStr,iVar3,param_5);
  }
  if (*(int *)(lpSrcStr[-1] + 0x10) == 0xdddd) {
    *(undefined1 **)(puVar8 + -8) = &LAB_1400092ca;
    FUN_1400066f0(lpSrcStr[-1] + 0x10);
  }
LAB_1400092ca:
  if (local_38 != '\0') {
    *(uint *)(local_50 + 0x3a8) = *(uint *)(local_50 + 0x3a8) & 0xfffffffd;
  }
  *(undefined8 *)(puVar8 + -8) = 0x1400092e9;
  return BVar9;
}

