
/* WARNING: Removing unreachable block (ram,0x00014000d144) */

ulonglong FUN_14000d040(byte *param_1,byte *param_2,ulonglong param_3)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  __acrt_ptd *p_Var4;
  ulonglong uVar5;
  uint uVar6;
  longlong lStack_28;
  undefined *puStack_20;
  longlong lStack_18;
  char cStack_10;
  
  if (DAT_14001ad90 == 0) {
    if (((param_1 == (byte *)0x0) || (param_2 == (byte *)0x0)) || (0x7fffffff < param_3)) {
      if (((param_1 == (byte *)0x0) || (param_2 == (byte *)0x0)) || (0x7fffffff < param_3)) {
        p_Var4 = FUN_14000664c();
        *(undefined4 *)p_Var4 = 0x16;
        FUN_1400064a4();
      }
      return 0x7fffffff;
    }
    if (param_3 == 0) {
      return 0;
    }
    while( true ) {
      bVar1 = *param_1;
      uVar3 = (uint)bVar1;
      param_1 = param_1 + 1;
      bVar2 = *param_2;
      uVar6 = (uint)bVar2;
      param_2 = param_2 + 1;
      if ((uint)bVar1 != (uint)bVar2) {
        uVar3 = bVar1 + 0x20;
        if (0x19 < bVar1 - 0x41) {
          uVar3 = (uint)bVar1;
        }
        if (bVar2 - 0x41 < 0x1a) {
          uVar6 = bVar2 + 0x20;
        }
      }
      uVar5 = (ulonglong)(uVar3 - uVar6);
      if ((uVar3 - uVar6 != 0) || (uVar3 == 0)) break;
      param_3 = param_3 - 1;
      if (param_3 == 0) {
        return uVar5;
      }
    }
    return uVar5;
  }
  if (((param_1 == (byte *)0x0) || (param_2 == (byte *)0x0)) || (0x7fffffff < param_3)) {
    p_Var4 = FUN_14000664c();
    *(undefined4 *)p_Var4 = 0x16;
    FUN_1400064a4();
    return 0x7fffffff;
  }
  if (param_3 == 0) {
    return 0;
  }
  cStack_10 = '\0';
  if (DAT_14001ad90 == 0) {
    puStack_20 = PTR_PTR_14001a768;
    cStack_10 = '\0';
  }
  else {
    lStack_28 = FUN_140005f60();
    puStack_20 = *(undefined **)(lStack_28 + 0x90);
    lStack_18 = *(longlong *)(lStack_28 + 0x88);
    __acrt_update_locale_info(lStack_28,(longlong *)&puStack_20);
    FUN_14000a7c8(lStack_28,&lStack_18);
    if ((*(uint *)(lStack_28 + 0x3a8) & 2) == 0) {
      cStack_10 = '\x01';
      *(uint *)(lStack_28 + 0x3a8) = *(uint *)(lStack_28 + 0x3a8) | 2;
    }
  }
  do {
    bVar1 = *param_1;
    param_1 = param_1 + 1;
    bVar1 = *(byte *)((ulonglong)bVar1 + *(longlong *)(puStack_20 + 0x110));
    uVar3 = (uint)bVar1 - (uint)*(byte *)((ulonglong)*param_2 + *(longlong *)(puStack_20 + 0x110));
    if ((uVar3 != 0) || (bVar1 == 0)) break;
    param_3 = param_3 - 1;
    param_2 = param_2 + 1;
  } while (param_3 != 0);
  if (cStack_10 != '\0') {
    *(uint *)(lStack_28 + 0x3a8) = *(uint *)(lStack_28 + 0x3a8) & 0xfffffffd;
  }
  return (ulonglong)uVar3;
}

