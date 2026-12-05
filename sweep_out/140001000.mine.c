
void FUN_140001000(longlong param_1)

{
  if (*(int *)(param_1 + 4) < 0x65) {
    *(int *)(param_1 + 4) = *(int *)(param_1 + 4) + 1;
    return;
  }
  *(undefined4 *)(param_1 + 4) = 100;
  return;
}

