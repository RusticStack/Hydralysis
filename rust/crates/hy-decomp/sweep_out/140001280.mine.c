
void FUN_140001280(void)

{
  code *pcVar1;
  bool bVar2;
  char cVar3;
  undefined8 uVar4;
  undefined4 *puVar5;
  ulonglong uVar6;
  undefined7 extraout_var;
  
  FUN_1400046c0(1);
  uVar4 = FUN_140001860();
  _set_fmode((int)uVar4);
  uVar4 = FUN_140001840();
  puVar5 = (undefined4 *)FUN_14000538c();
  *puVar5 = (int)uVar4;
  uVar4 = FUN_1400015a0(1);
  if ((char)uVar4 != '\0') {
    FUN_140001a10();
    FUN_140001740(0x140001a60);
    uVar4 = FUN_140001850();
    uVar6 = FUN_140004924((int)uVar4);
    if ((int)uVar6 == 0) {
      FUN_140001870();
      bVar2 = FUN_1400018e0();
      if ((int)CONCAT71(extraout_var,bVar2) != 0) {
        FUN_1400046e0(0x140001840);
      }
      _guard_check_icall();
      _guard_check_icall();
      uVar4 = FUN_140001840();
      _configthreadlocale((int)uVar4);
      cVar3 = FUN_140001880();
      if (cVar3 != '\0') {
        thunk_FUN_140004aa4();
      }
      FUN_140001840();
      uVar4 = thunk_FUN_140001840();
      if ((int)uVar4 == 0) {
        return;
      }
    }
  }
  FUN_140001920(7);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

