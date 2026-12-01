
uint FUN_140001350(void)

{
  uint uVar1;
  uint uVar2;
  undefined8 uVar3;
  __acrt_ptd *p_Var4;
  
  FUN_1400019a0();
  uVar3 = FUN_140001840();
  if ((uint)uVar3 < 2) {
    LOCK();
    UNLOCK();
    uVar1 = (uint)uVar3;
    uVar2 = DAT_14001ad94;
  }
  else {
    p_Var4 = FUN_14000664c();
    *(undefined4 *)p_Var4 = 0x16;
    FUN_1400064a4();
    uVar1 = DAT_14001ad94;
    uVar2 = 0xffffffff;
  }
  DAT_14001ad94 = uVar1;
  return uVar2;
}

