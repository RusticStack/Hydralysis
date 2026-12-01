
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_140004924(int param_1)

{
  longlong lVar1;
  longlong *plVar2;
  uint uVar3;
  __acrt_ptd *p_Var4;
  longlong *plVar5;
  ulonglong uVar6;
  char *pcVar7;
  uint uVar8;
  longlong *local_res10;
  ulonglong local_res18;
  ulonglong local_res20;
  
  uVar8 = 0;
  uVar3 = uVar8;
  if (param_1 == 0) goto LAB_140004a8e;
  if (1 < param_1 - 1U) {
    p_Var4 = FUN_14000664c();
    *(undefined4 *)p_Var4 = 0x16;
    FUN_1400064a4();
    uVar3 = 0x16;
    goto LAB_140004a8e;
  }
  __acrt_initialize_multibyte();
  FUN_140007388((HMODULE)0x0,&DAT_14001ac20,0x104);
  _DAT_14001ad60 = &DAT_14001ac20;
  if ((DAT_14001ad80 == (char *)0x0) || (pcVar7 = DAT_14001ad80, *DAT_14001ad80 == '\0')) {
    pcVar7 = &DAT_14001ac20;
  }
  local_res18 = 0;
  local_res20 = 0;
  FUN_140004704(pcVar7,(undefined8 *)0x0,(char *)0x0,(longlong *)&local_res18,
                (longlong *)&local_res20);
  uVar6 = local_res18;
  plVar5 = __acrt_allocate_buffer_for_argv(local_res18,local_res20,1);
  if (plVar5 == (longlong *)0x0) {
    p_Var4 = FUN_14000664c();
    uVar8 = 0xc;
    *(undefined4 *)p_Var4 = 0xc;
LAB_1400049e3:
    plVar5 = (longlong *)0x0;
  }
  else {
    FUN_140004704(pcVar7,plVar5,(char *)(plVar5 + uVar6),(longlong *)&local_res18,
                  (longlong *)&local_res20);
    if (param_1 == 1) {
      _DAT_14001ad68 = (int)local_res18 + -1;
      DAT_14001ad70 = plVar5;
      goto LAB_1400049e3;
    }
    local_res10 = (longlong *)0x0;
    uVar6 = thunk_FUN_140006aa8(plVar5,&local_res10);
    plVar2 = local_res10;
    uVar3 = (uint)uVar6;
    if (uVar3 != 0) {
      FUN_1400066f0(local_res10);
      local_res10 = (longlong *)0x0;
      FUN_1400066f0(plVar5);
      goto LAB_140004a8e;
    }
    _DAT_14001ad68 = 0;
    lVar1 = *local_res10;
    while (lVar1 != 0) {
      local_res10 = local_res10 + 1;
      _DAT_14001ad68 = _DAT_14001ad68 + 1;
      lVar1 = *local_res10;
    }
    local_res10 = (longlong *)0x0;
    DAT_14001ad70 = plVar2;
    FUN_1400066f0((LPVOID)0x0);
    local_res10 = (longlong *)0x0;
  }
  FUN_1400066f0(plVar5);
  uVar3 = uVar8;
LAB_140004a8e:
  return (ulonglong)uVar3;
}

