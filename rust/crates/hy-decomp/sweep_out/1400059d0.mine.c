
void FUN_1400059d0(void)

{
  code *pcVar1;
  BOOL BVar2;
  longlong lVar3;
  undefined1 *puVar4;
  undefined1 auStack_28 [8];
  undefined1 auStack_20 [32];
  
  lVar3 = __acrt_get_sigabrt_handler();
  if (lVar3 != 0) {
    FUN_14000a024(0x16);
  }
  puVar4 = auStack_28;
  if ((DAT_14001a0a0 & 2) != 0) {
    BVar2 = IsProcessorFeaturePresent(0x17);
    puVar4 = auStack_28;
    if (BVar2 != 0) {
      pcVar1 = (code *)swi(0x29);
      (*pcVar1)(7);
      puVar4 = auStack_20;
    }
    *(undefined1 **)(puVar4 + -8) = &LAB_140005a1b;
    FUN_1400061d8(3,0x40000015,1);
  }
                    /* WARNING: Subroutine does not return */
  *(undefined **)(puVar4 + -8) = &UNK_140005a25;
  FUN_14000516c(3);
}

