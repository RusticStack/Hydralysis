
void FUN_14000eff6(void)

{
  longlong lVar1;
  
  lVar1 = FUN_140002290();
  if (0 < *(int *)(lVar1 + 0x30)) {
    lVar1 = FUN_140002290();
    *(int *)(lVar1 + 0x30) = *(int *)(lVar1 + 0x30) + -1;
  }
  return;
}

