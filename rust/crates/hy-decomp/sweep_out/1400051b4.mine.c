
void FUN_1400051b4(uint param_1)

{
  code *pcVar1;
  bool bVar2;
  uint uVar3;
  HMODULE pHVar4;
  undefined7 extraout_var;
  int *piVar5;
  undefined4 auStackX_10 [2];
  int aiStackX_18 [2];
  undefined1 auStackX_20 [8];
  undefined1 auStack_38 [4];
  int aiStack_34 [3];
  undefined8 uStack_28;
  undefined4 *puStack_20;
  int *piStack_18;
  undefined1 *puStack_10;
  
  aiStackX_18[0] = 0;
  auStackX_10[0] = 0;
  uStack_28 = 0xfffffffffffffffe;
  pHVar4 = GetModuleHandleW((LPCWSTR)0x0);
  if ((((pHVar4 != (HMODULE)0x0) && ((short)pHVar4->unused == 0x5a4d)) &&
      (piVar5 = (int *)((longlong)&pHVar4->unused + (longlong)pHVar4[0xf].unused), *piVar5 == 0x4550
      )) && ((((short)piVar5[6] == 0x20b && (0xe < (uint)piVar5[0x21])) && (piVar5[0x3e] != 0)))) {
    FUN_1400050e0(param_1);
  }
  auStackX_20[0] = 0;
  puStack_20 = auStackX_10;
  piStack_18 = aiStackX_18;
  puStack_10 = auStackX_20;
  aiStack_34[0] = 2;
  aiStack_34[1] = 2;
  operator()<>(auStack_38,aiStack_34 + 1,&puStack_20,aiStack_34);
  if (aiStackX_18[0] == 0) {
    bVar2 = FUN_140008834();
    if ((int)CONCAT71(extraout_var,bVar2) == 1) {
      bVar2 = false;
    }
    else {
      uVar3 = FUN_140008800();
      bVar2 = (char)uVar3 == '\0';
    }
    if (aiStackX_18[0] == 0) {
      FUN_1400050b0(param_1,bVar2);
      pcVar1 = (code *)swi(3);
      (*pcVar1)();
      return;
    }
  }
  return;
}

