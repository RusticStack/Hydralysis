
void FUN_14000a7fc(longlong param_1,longlong *param_2,longlong param_3)

{
  longlong lVar1;
  
  if ((*param_2 != (&DAT_14001adf0)[param_3]) && ((DAT_14001a820 & *(uint *)(param_1 + 0x3a8)) == 0)
     ) {
    lVar1 = FUN_140007d14();
    *param_2 = lVar1;
  }
  return;
}

