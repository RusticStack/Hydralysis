
ulonglong FUN_14000bb80(byte *param_1,byte *param_2,ulonglong param_3)

{
  uint uVar1;
  int iVar2;
  ulonglong uVar3;
  longlong lVar4;
  __acrt_ptd *p_Var5;
  longlong local_20;
  longlong local_18;
  char local_10;
  
  if (DAT_14001ad90 == 0) {
    uVar3 = FUN_14000d040(param_1,param_2,param_3);
    return uVar3;
  }
  local_10 = '\0';
  lVar4 = FUN_140005f60();
  local_20 = *(longlong *)(lVar4 + 0x90);
  local_18 = *(longlong *)(lVar4 + 0x88);
  __acrt_update_locale_info(lVar4,&local_20);
  FUN_14000a7c8(lVar4,&local_18);
  if ((*(uint *)(lVar4 + 0x3a8) & 2) == 0) {
    *(uint *)(lVar4 + 0x3a8) = *(uint *)(lVar4 + 0x3a8) | 2;
    local_10 = '\x01';
  }
  if (param_3 == 0) {
    if (local_10 != '\0') {
      *(uint *)(lVar4 + 0x3a8) = *(uint *)(lVar4 + 0x3a8) & 0xfffffffd;
    }
    uVar3 = 0;
  }
  else if ((param_1 == (byte *)0x0) || (param_2 == (byte *)0x0)) {
    p_Var5 = FUN_14000664c();
    *(undefined4 *)p_Var5 = 0x16;
    FUN_1400064a4();
    if (local_10 != '\0') {
      *(uint *)(lVar4 + 0x3a8) = *(uint *)(lVar4 + 0x3a8) & 0xfffffffd;
    }
    uVar3 = 0x7fffffff;
  }
  else {
    uVar3 = 0x7fffffff;
    if (param_3 < 0x80000000) {
      if (*(ushort **)(local_20 + 0x130) == (ushort *)0x0) {
        uVar1 = FUN_14000d0d0(param_1,param_2,param_3,&local_20);
        if (local_10 != '\0') {
          *(uint *)(lVar4 + 0x3a8) = *(uint *)(lVar4 + 0x3a8) & 0xfffffffd;
        }
        return (ulonglong)uVar1;
      }
      iVar2 = __acrt_CompareStringA
                        ((__crt_locale_pointers *)&local_20,*(ushort **)(local_20 + 0x130),0x1001,
                         param_1,(int)param_3,param_2,(int)param_3,*(uint *)(local_20 + 0x14));
      if (iVar2 == 0) {
        p_Var5 = FUN_14000664c();
        *(undefined4 *)p_Var5 = 0x16;
      }
      else {
        uVar3 = (ulonglong)(iVar2 - 2);
      }
    }
    else {
      p_Var5 = FUN_14000664c();
      *(undefined4 *)p_Var5 = 0x16;
      FUN_1400064a4();
    }
    if (local_10 != '\0') {
      *(uint *)(lVar4 + 0x3a8) = *(uint *)(lVar4 + 0x3a8) & 0xfffffffd;
    }
  }
  return uVar3;
}

