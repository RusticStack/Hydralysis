
void SetUnwindTryBlock(undefined8 param_1,undefined8 param_2,longlong param_3,int param_4)

{
  longlong *plVar1;
  
  plVar1 = (longlong *)FUN_1400026e0();
  if (*(int *)((longlong)*(int *)(param_3 + 0x1c) + 4 + *plVar1) < param_4) {
    *(int *)((longlong)*(int *)(param_3 + 0x1c) + 4 + *plVar1) = param_4;
  }
  return;
}

