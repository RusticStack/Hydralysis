
void FUN_140004460(undefined8 *param_1)

{
  if (*(char *)(param_1 + 1) == 0) {
    *(undefined *)(param_1 + 1) = 0;
    *param_1 = 0;
    return;
  }
  thunk_FUN_1400066f0(*param_1);
  *(undefined *)(param_1 + 1) = 0;
  *param_1 = 0;
  return;
}

