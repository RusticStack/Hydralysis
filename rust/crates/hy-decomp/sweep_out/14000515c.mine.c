
/* WARNING: Removing unreachable block (ram,0x000140004ff1) */
/* WARNING: Removing unreachable block (ram,0x000140004ffe) */
/* WARNING: Removing unreachable block (ram,0x000140005008) */
/* WARNING: Removing unreachable block (ram,0x000140005017) */
/* WARNING: Removing unreachable block (ram,0x000140005022) */
/* WARNING: Removing unreachable block (ram,0x00014000502b) */
/* WARNING: Removing unreachable block (ram,0x000140005034) */

void FUN_14000515c(void)

{
  code *pcVar1;
  bool bVar2;
  uint uVar3;
  undefined7 extraout_var;
  undefined4 auStackX_10 [2];
  int aiStackX_18 [2];
  undefined1 auStackX_20 [8];
  undefined1 auStack_38 [4];
  int aiStack_34 [3];
  undefined8 uStack_28;
  undefined4 *puStack_20;
  int *piStack_18;
  undefined1 *puStack_10;
  
  aiStackX_18[0] = 1;
  auStackX_10[0] = 0;
  uStack_28 = 0xfffffffffffffffe;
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
      FUN_1400050b0(0,bVar2);
      pcVar1 = (code *)swi(3);
      (*pcVar1)();
      return;
    }
  }
  return;
}

