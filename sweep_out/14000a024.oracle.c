
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined8 FUN_14000a024(uint param_1)

{
  bool bVar1;
  __acrt_ptd *p_Var2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  byte bVar6;
  code *pcVar7;
  ulonglong *puVar8;
  undefined4 local_res10;
  
  p_Var2 = (__acrt_ptd *)0x0;
  local_res10 = 0;
  bVar1 = true;
  if (param_1 == 2) {
LAB_14000a07b:
    if (param_1 == 2) {
      puVar8 = (ulonglong *)&DAT_14001b540;
    }
    else if (param_1 == 6) {
LAB_14000a11d:
      puVar8 = &DAT_14001b550;
    }
    else if (param_1 == 0xf) {
      puVar8 = (ulonglong *)&DAT_14001b558;
    }
    else if (param_1 == 0x15) {
      puVar8 = (ulonglong *)&DAT_14001b548;
    }
    else {
      if (param_1 == 0x16) goto LAB_14000a11d;
      puVar8 = (ulonglong *)0x0;
    }
  }
  else {
    if (param_1 != 4) {
      if (param_1 != 6) {
        if ((param_1 == 8) || (param_1 == 0xb)) goto LAB_14000a0ab;
        if ((param_1 != 0xf) && ((param_1 != 0x15 && (param_1 != 0x16)))) goto LAB_14000a0fd;
      }
      goto LAB_14000a07b;
    }
LAB_14000a0ab:
    p_Var2 = FUN_140005fc0();
    if (p_Var2 == (__acrt_ptd *)0x0) {
      return 0xffffffff;
    }
    lVar5 = *(longlong *)p_Var2;
    lVar3 = lVar5 + 0xc0;
    for (; lVar5 != lVar3; lVar5 = lVar5 + 0x10) {
      if (*(uint *)(lVar5 + 4) == param_1) goto LAB_14000a0f8;
    }
    lVar5 = 0;
LAB_14000a0f8:
    if (lVar5 == 0) {
LAB_14000a0fd:
      p_Var2 = FUN_14000664c();
      *(undefined4 *)p_Var2 = 0x16;
      FUN_1400064a4();
      return 0xffffffff;
    }
    puVar8 = (ulonglong *)(lVar5 + 8);
    bVar1 = false;
  }
  lVar5 = 0;
  if (bVar1) {
    __acrt_lock(3);
  }
  pcVar7 = (code *)*puVar8;
  if (bVar1) {
    bVar6 = (byte)DAT_14001a040 & 0x3f;
    pcVar7 = (code *)(((ulonglong)pcVar7 ^ DAT_14001a040) >> bVar6 |
                     ((ulonglong)pcVar7 ^ DAT_14001a040) << 0x40 - bVar6);
  }
  if (pcVar7 == (code *)0x1) goto LAB_14000a206;
  if (pcVar7 == (code *)0x0) {
    if (bVar1) {
      __acrt_unlock(3);
    }
                    /* WARNING: Subroutine does not return */
    FUN_14000516c(3);
  }
  if ((param_1 < 0xc) && ((0x910U >> (param_1 & 0x1f) & 1) != 0)) {
    lVar5 = *(longlong *)(p_Var2 + 8);
    *(longlong *)(p_Var2 + 8) = 0;
    if (param_1 == 8) {
      lVar3 = FUN_140005f60();
      local_res10 = *(undefined4 *)(lVar3 + 0x10);
      lVar3 = FUN_140005f60();
      *(undefined4 *)(lVar3 + 0x10) = 0x8c;
      goto LAB_14000a1be;
    }
  }
  else {
LAB_14000a1be:
    if (param_1 == 8) {
      lVar3 = *(longlong *)p_Var2;
      for (lVar4 = lVar3 + 0x30; lVar4 != lVar3 + 0xc0; lVar4 = lVar4 + 0x10) {
        *(undefined8 *)(lVar4 + 8) = 0;
      }
      goto LAB_14000a206;
    }
  }
  *puVar8 = DAT_14001a040;
LAB_14000a206:
  if (bVar1) {
    __acrt_unlock(3);
  }
  if (pcVar7 != (code *)0x1) {
    if (param_1 == 8) {
      lVar3 = FUN_140005f60();
      (*pcVar7)(8,*(undefined4 *)(lVar3 + 0x10));
    }
    else {
      (*pcVar7)(param_1);
    }
    if (((param_1 < 0xc) && ((0x910U >> (param_1 & 0x1f) & 1) != 0)) &&
       (*(longlong *)(p_Var2 + 8) = lVar5, param_1 == 8)) {
      lVar5 = FUN_140005f60();
      *(undefined4 *)(lVar5 + 0x10) = local_res10;
    }
  }
  return 0;
}

