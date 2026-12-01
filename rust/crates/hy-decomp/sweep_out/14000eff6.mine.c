
void FUN_14000eff6(void)

{
  PVOID pvVar1;
  
  pvVar1 = FUN_140002290();
  if (0 < *(int *)((longlong)pvVar1 + 0x30)) {
    pvVar1 = FUN_140002290();
    *(int *)((longlong)pvVar1 + 0x30) = *(int *)((longlong)pvVar1 + 0x30) + -1;
  }
  return;
}

